package authutil

import (
	"container/list"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCIMDCacheMaxEntries    = 512
	defaultCIMDCacheMaxConcurrent = 16
	defaultCIMDCacheTTL           = 5 * time.Minute
	defaultCIMDCacheMinTTL        = 30 * time.Second
	defaultCIMDCacheMaxTTL        = 1 * time.Hour
	defaultCIMDCacheFetchTimeout  = 10 * time.Second
)

// CIMDCacheOptions configures NewCIMDCache.
type CIMDCacheOptions struct {
	// Client overrides the HTTP client used for outbound CIMD fetches.
	// When nil, the pooled SSRF-safe defaultCIMDClient is used. HTTP redirects
	// are always blocked regardless of Client.CheckRedirect.
	Client *http.Client

	// MaxEntries bounds the O(1) LRU cache capacity (defaults to 512).
	MaxEntries int

	// MaxConcurrentFetches bounds simultaneous outbound CIMD HTTP fetches
	// across distinct URLs (defaults to 16). Callers waiting for a slot honor
	// their own ctx cancellation.
	MaxConcurrentFetches int

	// DefaultTTL is used when a CIMD response omits Cache-Control max-age
	// (defaults to 5m).
	DefaultTTL time.Duration

	// MinTTL sets the lower clamp on Cache-Control max-age values > 0
	// (defaults to 30s).
	MinTTL time.Duration

	// MaxTTL sets the upper clamp on Cache-Control max-age values
	// (defaults to 1h).
	MaxTTL time.Duration

	// FetchTimeout bounds each coalesced outbound CIMD fetch (defaults to 10s).
	FetchTimeout time.Duration

	// Now overrides the clock source for testing (defaults to time.Now).
	Now func() time.Time
}

type cimdCacheEntry struct {
	url       string
	doc       ClientMetadata
	etag      string
	expiresAt time.Time
}

type cimdInflight struct {
	done chan struct{}
	doc  ClientMetadata
	err  error
}

// CIMDCache resolves Client ID Metadata Documents via FetchCIMD with a bounded
// O(1) LRU cache, Cache-Control max-age / ETag conditional revalidation
// (draft-ietf-oauth-client-id-metadata-document-00 §4.2), and per-URL
// singleflight request coalescing.
type CIMDCache struct {
	client       *http.Client
	maxEntries   int
	defaultTTL   time.Duration
	minTTL       time.Duration
	maxTTL       time.Duration
	fetchTimeout time.Duration
	now          func() time.Time
	sem          chan struct{}

	mu       sync.Mutex
	entries  map[string]*list.Element
	order    *list.List // oldest at Front(), newest at Back()
	inflight map[string]*cimdInflight
}

// NewCIMDCache constructs a bounded, concurrency-safe CIMD cache.
func NewCIMDCache(opts *CIMDCacheOptions) *CIMDCache {
	maxConcurrent := defaultCIMDCacheMaxConcurrent
	c := &CIMDCache{
		maxEntries:   defaultCIMDCacheMaxEntries,
		defaultTTL:   defaultCIMDCacheTTL,
		minTTL:       defaultCIMDCacheMinTTL,
		maxTTL:       defaultCIMDCacheMaxTTL,
		fetchTimeout: defaultCIMDCacheFetchTimeout,
		now:          time.Now,
		entries:      make(map[string]*list.Element),
		order:        list.New(),
		inflight:     make(map[string]*cimdInflight),
	}
	if opts != nil {
		c.client = opts.Client
		if opts.MaxEntries > 0 {
			c.maxEntries = opts.MaxEntries
		}
		if opts.MaxConcurrentFetches > 0 {
			maxConcurrent = opts.MaxConcurrentFetches
		}
		if opts.DefaultTTL > 0 {
			c.defaultTTL = opts.DefaultTTL
		}
		if opts.MinTTL > 0 {
			c.minTTL = opts.MinTTL
		}
		if opts.MaxTTL > 0 {
			c.maxTTL = opts.MaxTTL
		}
		if opts.FetchTimeout > 0 {
			c.fetchTimeout = opts.FetchTimeout
		}
		if opts.Now != nil {
			c.now = opts.Now
		}
	}
	if c.maxTTL < c.minTTL {
		c.maxTTL = c.minTTL
	}
	if c.defaultTTL < c.minTTL {
		c.defaultTTL = c.minTTL
	}
	if c.defaultTTL > c.maxTTL {
		c.defaultTTL = c.maxTTL
	}
	c.sem = make(chan struct{}, maxConcurrent)
	return c
}

// Len returns the number of cached CIMD entries currently held.
func (c *CIMDCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// Resolve returns the validated ClientMetadata for metadataURL, serving fresh
// cached entries without network I/O, coalescing concurrent misses per URL,
// and revalidating stale ETag entries with If-None-Match.
func (c *CIMDCache) Resolve(ctx context.Context, metadataURL string) (ClientMetadata, error) {
	if !isValidCIMDURL(metadataURL) {
		return ClientMetadata{}, fetchInvalidCIMDURLError(metadataURL)
	}

	now := c.now()
	c.mu.Lock()
	var staleEntry cimdCacheEntry
	var hasStale bool
	if elem, ok := c.entries[metadataURL]; ok {
		entry := elem.Value.(cimdCacheEntry)
		if now.Before(entry.expiresAt) {
			c.order.MoveToBack(elem)
			c.mu.Unlock()
			return entry.doc, nil
		}
		staleEntry = entry
		hasStale = true
	}

	if call, waiting := c.inflight[metadataURL]; waiting {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ClientMetadata{}, ctx.Err()
		case <-call.done:
			return call.doc, call.err
		}
	}

	call := &cimdInflight{done: make(chan struct{})}
	c.inflight[metadataURL] = call
	c.mu.Unlock()

	var ifNoneMatch string
	if hasStale {
		ifNoneMatch = staleEntry.etag
	}

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		c.finishInflight(metadataURL, call, ClientMetadata{}, ctx.Err())
		return ClientMetadata{}, ctx.Err()
	}

	// Detach caller cancellation during the coalesced fetch so one cancelled
	// caller cannot abort sibling waiters, while bounding execution with a
	// finite timeout and the concurrency semaphore above.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.fetchTimeout)
	res, err := fetchCIMDWithHeaders(fetchCtx, c.client, metadataURL, ifNoneMatch)
	cancel()

	var resolvedDoc ClientMetadata
	if err == nil {
		resolvedDoc = res.doc
		if res.notModified && hasStale {
			resolvedDoc = staleEntry.doc
			if res.etag == "" {
				res.etag = staleEntry.etag
			}
		}
		c.storeResult(metadataURL, resolvedDoc, res)
	}

	c.finishInflight(metadataURL, call, resolvedDoc, err)

	if ctx.Err() != nil {
		return ClientMetadata{}, ctx.Err()
	}
	return resolvedDoc, err
}

func (c *CIMDCache) finishInflight(metadataURL string, call *cimdInflight, doc ClientMetadata, err error) {
	c.mu.Lock()
	call.doc = doc
	call.err = err
	delete(c.inflight, metadataURL)
	close(call.done)
	c.mu.Unlock()
}

func (c *CIMDCache) storeResult(metadataURL string, doc ClientMetadata, res cimdFetchResult) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if res.noStore {
		if elem, ok := c.entries[metadataURL]; ok {
			c.order.Remove(elem)
			delete(c.entries, metadataURL)
		}
		return
	}

	ttl, cacheable := c.computeTTL(res)
	if !cacheable && res.etag == "" {
		if elem, ok := c.entries[metadataURL]; ok {
			c.order.Remove(elem)
			delete(c.entries, metadataURL)
		}
		return
	}

	entry := cimdCacheEntry{
		url:       metadataURL,
		doc:       doc,
		etag:      res.etag,
		expiresAt: now.Add(ttl),
	}
	if !cacheable {
		// Store immediately stale so the next lookup sends If-None-Match.
		entry.expiresAt = now
	}

	if elem, ok := c.entries[metadataURL]; ok {
		elem.Value = entry
		c.order.MoveToBack(elem)
		return
	}
	for len(c.entries) >= c.maxEntries {
		front := c.order.Front()
		if front == nil {
			break
		}
		oldest := front.Value.(cimdCacheEntry)
		c.order.Remove(front)
		delete(c.entries, oldest.url)
	}
	c.entries[metadataURL] = c.order.PushBack(entry)
}

func (c *CIMDCache) computeTTL(res cimdFetchResult) (time.Duration, bool) {
	if res.noCache {
		return 0, false
	}
	if res.hasMaxAge {
		if res.maxAgeSec <= 0 {
			return 0, false
		}
		ttl := time.Duration(res.maxAgeSec) * time.Second
		if ttl < c.minTTL {
			return c.minTTL, true
		}
		if ttl > c.maxTTL {
			return c.maxTTL, true
		}
		return ttl, true
	}
	return c.defaultTTL, true
}

func fetchInvalidCIMDURLError(metadataURL string) error {
	return fmt.Errorf("invalid CIMD client_id URL %q", metadataURL)
}

type cacheControlDirectives struct {
	maxAgeSec int64
	hasMaxAge bool
	noCache   bool
	noStore   bool
}

func parseCacheControl(header string) cacheControlDirectives {
	var out cacheControlDirectives
	if strings.TrimSpace(header) == "" {
		return out
	}
	for raw := range strings.SplitSeq(header, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		key, val, hasVal := strings.Cut(part, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		switch key {
		case "no-store":
			out.noStore = true
		case "no-cache":
			out.noCache = true
		case "max-age":
			if !hasVal {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			secs, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				continue
			}
			out.maxAgeSec = secs
			out.hasMaxAge = true
		}
	}
	return out
}
