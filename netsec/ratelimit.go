package netsec

import (
	"container/list"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxRateLimitEntries caps per-IP rate-limiter map size to prevent
	// memory exhaustion under spoofed-IP floods.
	DefaultMaxRateLimitEntries = 4096

	// DefaultStaleBucketAge is the idle age after which entries are evicted
	// when a rate limiter reaches capacity.
	DefaultStaleBucketAge = 5 * time.Minute

	// DefaultMaxMCPRequestBodyBytes caps MCP JSON-RPC ingress request bodies (4 MiB).
	DefaultMaxMCPRequestBodyBytes = 4 << 20

	// DefaultMaxOAuthRequestBodyBytes caps OAuth registration and token bodies (64 KiB).
	DefaultMaxOAuthRequestBodyBytes = 64 << 10
)

// ParseTrustedProxyHops parses a TRUSTED_PROXY_HOPS environment variable value.
// An empty string returns 0 (ignore X-Forwarded-For and use r.RemoteAddr).
func ParseTrustedProxyHops(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid TRUSTED_PROXY_HOPS %q: must be a non-negative integer", raw)
	}
	return n, nil
}

// ClientIP extracts the caller IP address from r. When trustedProxyHops is 0,
// X-Forwarded-For is ignored and r.RemoteAddr is parsed directly. When
// trustedProxyHops is N > 0, X-Forwarded-For values are split on commas and
// the N-th entry from the right is validated with net.ParseIP, preventing
// clients from spoofing leftmost X-Forwarded-For entries.
func ClientIP(r *http.Request, trustedProxyHops int) string {
	if r == nil {
		return "unknown"
	}
	if trustedProxyHops > 0 {
		if candidate, ok := nthRightmostHeaderValue(r.Header.Values("X-Forwarded-For"), trustedProxyHops); ok {
			if ip := net.ParseIP(candidate); ip != nil {
				return ip.String()
			}
		}
	}
	return RemoteAddrIP(r.RemoteAddr)
}

// nthRightmostHeaderValue returns the n-th comma-separated entry from the right
// across one or more HTTP header values without allocating intermediate slices.
func nthRightmostHeaderValue(headers []string, n int) (string, bool) {
	if n <= 0 {
		return "", false
	}
	remaining := n
	for i := len(headers) - 1; i >= 0; i-- {
		s := headers[i]
		for {
			comma := strings.LastIndexByte(s, ',')
			part := s
			if comma >= 0 {
				part = s[comma+1:]
			}
			remaining--
			if remaining == 0 {
				return strings.TrimSpace(part), true
			}
			if comma < 0 {
				break
			}
			s = s[:comma]
		}
	}
	return "", false
}

// RemoteAddrIP extracts and validates the IP address portion of an HTTP
// RemoteAddr string ("ip:port" or bare "ip").
func RemoteAddrIP(remoteAddr string) string {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return "unknown"
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
		host = strings.TrimSpace(h)
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return "unknown"
}

// rateLimitKey normalizes an IP string into a rate-limit bucket key.
// IPv6 addresses are aggregated to their /64 prefix to prevent callers from
// rotating /128 interface identifiers within a single /64 allocation.
func rateLimitKey(ip string) string {
	raw := strings.TrimSpace(ip)
	if raw == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

type tokenBucket struct {
	key    string
	tokens float64
	last   time.Time
}

// IPRateLimiter is a zero-dependency, bounded per-IP token-bucket rate limiter
// using O(1) LRU eviction, IPv6 /64 aggregation, and a shared overflow bucket
// under active floods so uncached callers cannot evict active buckets or reset
// their own burst allowance.
type IPRateLimiter struct {
	mu           sync.Mutex
	refillPerSec float64
	burst        float64
	maxEntries   int
	staleAge     time.Duration
	now          func() time.Time
	buckets      map[string]*list.Element
	lru          *list.List
	overflow     *tokenBucket
}

// NewIPRateLimiter creates a bounded per-IP token-bucket limiter.
// If maxEntries <= 0, DefaultMaxRateLimitEntries is used.
func NewIPRateLimiter(refillPerSec, burst float64, maxEntries int) *IPRateLimiter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxRateLimitEntries
	}
	return &IPRateLimiter{
		refillPerSec: refillPerSec,
		burst:        burst,
		maxEntries:   maxEntries,
		staleAge:     DefaultStaleBucketAge,
		now:          time.Now,
		buckets:      make(map[string]*list.Element),
		lru:          list.New(),
	}
}

// Allow reports whether a request from ip may proceed and consumes one token.
func (l *IPRateLimiter) Allow(ip string) bool {
	if l == nil || l.burst <= 0 {
		return true
	}
	key := rateLimitKey(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if elem, ok := l.buckets[key]; ok {
		b := elem.Value.(*tokenBucket)
		l.lru.MoveToFront(elem)
		return l.consumeLocked(b, now)
	}

	if len(l.buckets) >= l.maxEntries {
		// Evict stale tail entry in O(1); if even the oldest entry is still
		// active, throttle new unknown keys through the shared overflow bucket
		// rather than evicting an active caller or granting fresh bursts.
		tail := l.lru.Back()
		if tail != nil {
			oldest := tail.Value.(*tokenBucket)
			if now.Sub(oldest.last) >= l.staleAge {
				l.lru.Remove(tail)
				delete(l.buckets, oldest.key)
			}
		}
	}

	if len(l.buckets) >= l.maxEntries {
		if l.overflow == nil {
			l.overflow = &tokenBucket{key: "_overflow", tokens: l.burst, last: now}
		}
		return l.consumeLocked(l.overflow, now)
	}

	b := &tokenBucket{key: key, tokens: l.burst - 1, last: now}
	l.buckets[key] = l.lru.PushFront(b)
	return true
}

func (l *IPRateLimiter) consumeLocked(b *tokenBucket, now time.Time) bool {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.refillPerSec
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type rateLimitConfig struct {
	trustedProxyHops int
	clientIPFunc     func(*http.Request) string
	onRateLimited    func(r *http.Request, bucket, remoteIP string)
}

// RateLimitOption configures IPRateLimiter HTTP middleware behavior.
type RateLimitOption func(*rateLimitConfig)

// WithTrustedProxyHops sets the right-to-left X-Forwarded-For hop count used
// to resolve client IPs in rate-limiting middleware.
func WithTrustedProxyHops(hops int) RateLimitOption {
	return func(c *rateLimitConfig) {
		if hops < 0 {
			hops = 0
		}
		c.trustedProxyHops = hops
	}
}

// WithClientIPFunc overrides client IP extraction in rate-limiting middleware.
func WithClientIPFunc(fn func(*http.Request) string) RateLimitOption {
	return func(c *rateLimitConfig) {
		c.clientIPFunc = fn
	}
}

// WithOnRateLimited registers a callback invoked before writing HTTP 429.
// When unset, rejections log a structured WARNING event via slog.Default().
func WithOnRateLimited(fn func(r *http.Request, bucket, remoteIP string)) RateLimitOption {
	return func(c *rateLimitConfig) {
		c.onRateLimited = fn
	}
}

// Middleware returns an HTTP middleware that enforces l per client IP, emitting
// Retry-After and HTTP 429 Too Many Requests when exhausted.
func (l *IPRateLimiter) Middleware(bucketName string, retryAfterSec int, opts ...RateLimitOption) func(http.Handler) http.Handler {
	cfg := rateLimitConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	retryAfter := strconv.Itoa(max(retryAfterSec, 1))
	resolveIP := cfg.clientIPFunc
	if resolveIP == nil {
		hops := cfg.trustedProxyHops
		resolveIP = func(r *http.Request) string {
			return ClientIP(r, hops)
		}
	}
	onLimited := cfg.onRateLimited
	if onLimited == nil {
		onLimited = func(r *http.Request, bucket, remoteIP string) {
			slog.Default().Warn("rate limit exceeded",
				"event", "rate_limited",
				"bucket", bucket,
				"remoteIP", remoteIP,
				"path", r.URL.Path,
			)
		}
	}

	return func(next http.Handler) http.Handler {
		if l == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := resolveIP(r)
			if !l.Allow(ip) {
				onLimited(r, bucketName, ip)
				w.Header().Set("Retry-After", retryAfter)
				http.Error(w, "Too many requests; please retry shortly", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimiters bundles recommended per-endpoint token buckets for OAuth DCR,
// OAuth interactive/token endpoints, and burst-safe MCP ingress.
type RateLimiters struct {
	DCR   *IPRateLimiter
	OAuth *IPRateLimiter
	MCP   *IPRateLimiter
}

// DefaultRateLimiters returns tuned per-endpoint limiters that protect
// unauthenticated OAuth endpoints tightly while accommodating 30-50x parallel
// agent tool fan-outs on MCP ingress without false 429 responses.
func DefaultRateLimiters() *RateLimiters {
	return &RateLimiters{
		DCR:   NewIPRateLimiter(10.0/3600.0, 5, DefaultMaxRateLimitEntries),
		OAuth: NewIPRateLimiter(1.0, 15, DefaultMaxRateLimitEntries),
		MCP:   NewIPRateLimiter(20.0, 100, DefaultMaxRateLimitEntries),
	}
}

// MaxBodyBytes returns an HTTP middleware that wraps non-nil request bodies
// with http.MaxBytesReader capped at maxBytes.
func MaxBodyBytes(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if maxBytes <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}
