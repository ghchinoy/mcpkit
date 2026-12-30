// Package feedback provides a strictly opt-in send_feedback MCP tool and
// pluggable sink abstraction for Go MCP servers built on mcpkit and
// modelcontextprotocol/go-sdk.
//
// Nothing in mcpkit registers this tool automatically. Server authors opt in
// explicitly by calling Attach(server, opts) with a configured Sink.
package feedback

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ghchinoy/mcpkit/authutil"
	"github.com/ghchinoy/mcpkit/netsec"
	"github.com/ghchinoy/mcpkit/telemetry"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// DefaultToolName is the default MCP tool name registered by Attach.
	DefaultToolName = "send_feedback"

	// DefaultToolTitle is the default human-readable tool title registered by Attach.
	DefaultToolTitle = "Send Feedback"

	// DefaultToolDescription discloses captured metadata transparently to MCP hosts and users.
	DefaultToolDescription = "Submit bug reports, feature requests, data corrections, or usability feedback to the server operators. " +
		"Automatically records MCP client name and version, protocol version, server name and version, timestamp, " +
		"and authenticated caller identity (when present) alongside your message."

	// DefaultMaxMessageBytes caps the feedback message UTF-8 byte length (4 KiB).
	DefaultMaxMessageBytes = 4096

	// DefaultMaxToolNameBytes caps the optional related tool_name field.
	DefaultMaxToolNameBytes = 128

	// DefaultMaxContextEntries caps the optional context key-value map length.
	DefaultMaxContextEntries = 16

	// DefaultMaxContextKeyBytes caps each context map key in bytes.
	DefaultMaxContextKeyBytes = 64

	// DefaultMaxContextValueBytes caps each context map value in bytes.
	DefaultMaxContextValueBytes = 256

	// DefaultMaxContextTotalBytes caps the combined byte size of all context keys and values.
	DefaultMaxContextTotalBytes = 2048

	// DefaultRateLimitPerHour is the default sustained feedback rate per caller.
	DefaultRateLimitPerHour = 5.0

	// DefaultRateLimitBurst is the default burst allowance per caller.
	DefaultRateLimitBurst = 5

	// DefaultMaxRateLimitEntries caps tracked rate-limit keys in memory.
	DefaultMaxRateLimitEntries = netsec.DefaultMaxRateLimitEntries

	defaultStaleKeyAge   = time.Hour
	clientInfoMetaKey    = "io.modelcontextprotocol/clientInfo"
	maxClientFieldLength = 64
)

var (
	// ErrNilServer is returned by Attach when server is nil.
	ErrNilServer = errors.New("feedback: server must not be nil")

	// ErrNilSink is returned by Attach when opts or opts.Sink is nil.
	ErrNilSink = errors.New("feedback: sink must not be nil")

	// ErrSinkCapacityExceeded is returned by JSONLSink when appending an entry
	// would exceed its configured file or line size bound.
	ErrSinkCapacityExceeded = errors.New("feedback: sink capacity exceeded")
)

var validCategories = map[string]struct{}{
	"bug":     {},
	"feature": {},
	"data":    {},
	"ux":      {},
	"other":   {},
}

// Sink receives validated feedback entries for persistence or forwarding.
type Sink interface {
	Write(ctx context.Context, entry Entry) error
}

// SinkFunc adapts an ordinary function to the Sink interface.
type SinkFunc func(ctx context.Context, entry Entry) error

// Write calls f(ctx, entry).
func (f SinkFunc) Write(ctx context.Context, entry Entry) error {
	return f(ctx, entry)
}

type openWorldReporter interface {
	openWorld() bool
}

// Entry is the normalized, metadata-enriched feedback record passed to a Sink.
type Entry struct {
	ID              string            `json:"id"`
	Timestamp       time.Time         `json:"timestamp"`
	Message         string            `json:"message"`
	Category        string            `json:"category"`
	ToolName        string            `json:"tool_name,omitempty"`
	Rating          *int              `json:"rating,omitempty"`
	Context         map[string]string `json:"context,omitempty"`
	ClientName      string            `json:"client_name,omitempty"`
	ClientVersion   string            `json:"client_version,omitempty"`
	ProtocolVersion string            `json:"protocol_version,omitempty"`
	ServerName      string            `json:"server_name,omitempty"`
	ServerVersion   string            `json:"server_version,omitempty"`
	Subject         string            `json:"subject,omitempty"`
	ClientID        string            `json:"client_id,omitempty"`
}

// Args defines the MCP tool input schema for send_feedback.
type Args struct {
	Message  string            `json:"message" jsonschema:"Feedback message describing the issue, request, or observation (required, max 4096 bytes)"`
	Category string            `json:"category,omitempty" jsonschema:"Optional feedback category: bug, feature, data, ux, or other"`
	ToolName string            `json:"tool_name,omitempty" jsonschema:"Optional MCP tool name this feedback relates to"`
	Rating   *int              `json:"rating,omitempty" jsonschema:"Optional satisfaction rating from 1 (poor) to 5 (excellent)"`
	Context  map[string]string `json:"context,omitempty" jsonschema:"Optional bounded key-value metadata for troubleshooting"`
}

// Result defines the structured MCP tool output returned by send_feedback.
type Result struct {
	ID         string `json:"id"`
	Accepted   bool   `json:"accepted"`
	Category   string `json:"category"`
	ReceivedAt string `json:"received_at"`
}

// RateLimitConfig tunes the built-in per-subject/per-client token bucket.
// Callers without a verified Subject or ClientID share a single "anonymous"
// bucket; pair feedback.Attach with netsec.IPRateLimiter or a trusted
// server-derived SubjectExtractor if unauthenticated callers need per-client
// isolation.
type RateLimitConfig struct {
	// PerHour sets the sustained refill rate per caller (default 5.0).
	PerHour float64

	// Burst sets the maximum burst allowance per caller (default 5).
	Burst int

	// MaxEntries caps tracked caller buckets in memory (default 4096).
	MaxEntries int

	// Disabled turns off the built-in feedback rate limiter when true.
	Disabled bool
}

// SubjectExtractor resolves authenticated caller identity (subject and OAuth
// client ID) from ctx. When nil, Attach inspects TokenInfoExtractor (or go-sdk
// auth.TokenInfoFromContext). Unauthenticated callers with empty sub and
// clientID share the "anonymous" rate-limit bucket; never derive rate-limit
// identities from untrusted client metadata or User-Agent headers.
type SubjectExtractor func(ctx context.Context) (sub, clientID string)

// Options configures the opt-in feedback tool registered by Attach.
type Options struct {
	// Sink is the required destination for accepted feedback entries.
	Sink Sink

	// ToolName overrides DefaultToolName ("send_feedback").
	ToolName string

	// ToolTitle overrides DefaultToolTitle ("Send Feedback").
	ToolTitle string

	// ToolDescription overrides DefaultToolDescription.
	ToolDescription string

	// ServerName and ServerVersion populate Entry.ServerName and Entry.ServerVersion.
	ServerName    string
	ServerVersion string

	// Icons attaches optional MCP tool icons.
	Icons []mcp.Icon

	// OpenWorldHint overrides ToolAnnotations.OpenWorldHint. When nil, Attach
	// sets true for WebhookSink and false for local sinks (SlogSink, JSONLSink,
	// or custom sinks).
	OpenWorldHint *bool

	// MaxMessageBytes overrides DefaultMaxMessageBytes (4096).
	MaxMessageBytes int

	// MaxContextEntries overrides DefaultMaxContextEntries (16).
	MaxContextEntries int

	// MaxContextTotalBytes overrides DefaultMaxContextTotalBytes (2048).
	MaxContextTotalBytes int

	// RateLimit configures the per-caller token bucket (default 5/hour, burst 5).
	RateLimit RateLimitConfig

	// RateLimiter optionally supplies a pre-constructed RateLimiter shared
	// across multiple Attach calls (for example, when a stateless server builds
	// a fresh *mcp.Server per HTTP request). When non-nil and RateLimit.Disabled
	// is false, Attach reuses RateLimiter instead of allocating a new limiter.
	RateLimiter *RateLimiter

	// RequiredScope optionally gates the tool on a single OAuth scope checked
	// via TokenInfoExtractor (or go-sdk auth.TokenInfoFromContext when nil).
	RequiredScope string

	// RequiredScopes optionally gates the tool on any one of the listed OAuth
	// scopes (OR semantics). When both RequiredScope and RequiredScopes are set,
	// Attach combines them into a single any-of scope list.
	RequiredScopes []string

	// TokenInfoExtractor optionally resolves go-sdk auth.TokenInfo from ctx for
	// RequiredScope / RequiredScopes enforcement and default caller identity
	// extraction. When nil, Attach uses sdkauth.TokenInfoFromContext.
	TokenInfoExtractor func(ctx context.Context) *sdkauth.TokenInfo

	// Authorizer optionally enforces custom caller authorization before rate
	// limiting or writing to Sink. Returning a non-nil error rejects the call
	// with a Permission Denied tool result.
	Authorizer func(ctx context.Context) error

	// SubjectExtractor optionally extracts caller subject and client_id from ctx.
	// When nil, Attach reads UserID and Extra["client_id"] from
	// TokenInfoExtractor (or go-sdk auth.TokenInfoFromContext).
	SubjectExtractor SubjectExtractor

	// Logger is the fallback structured logger used when sink writes fail.
	Logger *slog.Logger

	// now overrides the clock for deterministic tests.
	now func() time.Time
}

// RateLimiter enforces per-caller token-bucket rate limits for feedback tools.
// Construct one with NewRateLimiter and pass it via Options.RateLimiter when a
// stateless server constructs a fresh *mcp.Server per HTTP request so rate
// limits persist across requests.
type RateLimiter struct {
	inner *keyRateLimiter
}

// NewRateLimiter constructs a shareable, concurrency-safe RateLimiter from cfg.
// Zero or negative rate fields default to DefaultRateLimitPerHour,
// DefaultRateLimitBurst, and DefaultMaxRateLimitEntries. When cfg.Disabled is
// true, Allow always returns true.
func NewRateLimiter(cfg RateLimitConfig) *RateLimiter {
	return newRateLimiterWithClock(cfg, nil)
}

func newRateLimiterWithClock(cfg RateLimitConfig, now func() time.Time) *RateLimiter {
	if cfg.Disabled {
		return &RateLimiter{}
	}
	norm := normalizeRateLimitConfig(cfg)
	return &RateLimiter{
		inner: newKeyRateLimiter(
			norm.PerHour/3600.0,
			float64(norm.Burst),
			norm.MaxEntries,
			now,
		),
	}
}

// Allow consumes one token for key and reports whether the call is permitted.
func (l *RateLimiter) Allow(key string) bool {
	if l == nil || l.inner == nil {
		return true
	}
	return l.inner.allow(key)
}

func boolPtr(v bool) *bool { return &v }

// Attach registers the opt-in feedback MCP tool on server. It returns
// ErrNilServer or ErrNilSink when required arguments are absent.
//
// In stateless Streamable HTTP deployments, prefer reusing a single *mcp.Server
// instance across requests. If your server constructs a new *mcp.Server per
// request (for example, per-tenant wiring in transport.NewMultiplexer's
// getServer callback), create one long-lived *RateLimiter via NewRateLimiter
// and pass it in Options.RateLimiter so per-caller rate limits persist across
// requests.
func Attach(server *mcp.Server, opts *Options) error {
	if server == nil {
		return ErrNilServer
	}
	if opts == nil || opts.Sink == nil {
		return ErrNilSink
	}

	cfg := normalizeOptions(opts)
	h := newFeedbackHandler(cfg)

	openWorld := false
	if cfg.OpenWorldHint != nil {
		openWorld = *cfg.OpenWorldHint
	} else if reporter, ok := cfg.Sink.(openWorldReporter); ok {
		openWorld = reporter.openWorld()
	}

	tool := &mcp.Tool{
		Name:        cfg.ToolName,
		Title:       cfg.ToolTitle,
		Description: cfg.ToolDescription,
		Icons:       cfg.Icons,
		Annotations: &mcp.ToolAnnotations{
			Title:           cfg.ToolTitle,
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(openWorld),
		},
	}

	toolHandler := h.handle
	if len(cfg.RequiredScopes) > 0 {
		switch {
		case cfg.TokenInfoExtractor != nil:
			toolHandler = requireAnyScopeWithExtractor(cfg.RequiredScopes, cfg.TokenInfoExtractor, toolHandler)
		case len(cfg.RequiredScopes) == 1:
			toolHandler = authutil.RequireScope(cfg.RequiredScopes[0], toolHandler)
		default:
			toolHandler = authutil.RequireAnyScope(cfg.RequiredScopes, toolHandler)
		}
	}

	mcp.AddTool(server, tool, toolHandler)
	return nil
}

func normalizeRateLimitConfig(cfg RateLimitConfig) RateLimitConfig {
	if cfg.PerHour <= 0 {
		cfg.PerHour = DefaultRateLimitPerHour
	}
	if cfg.Burst <= 0 {
		cfg.Burst = DefaultRateLimitBurst
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxRateLimitEntries
	}
	return cfg
}

func collectRequiredScopes(single string, many []string) []string {
	var scopes []string
	if trimmed := strings.TrimSpace(single); trimmed != "" {
		scopes = append(scopes, trimmed)
	}
	for _, s := range many {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || slices.Contains(scopes, trimmed) {
			continue
		}
		scopes = append(scopes, trimmed)
	}
	return scopes
}

func requireAnyScopeWithExtractor[In, Out any](
	scopes []string,
	extractor func(ctx context.Context) *sdkauth.TokenInfo,
	handler func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error) {
	allowed := slices.Clone(scopes)
	return func(ctx context.Context, req *mcp.CallToolRequest, args In) (*mcp.CallToolResult, Out, error) {
		if !authutil.TokenInfoHasAnyScope(extractor(ctx), allowed...) {
			var zeroOut Out
			return toolErrorResult(formatScopeDeniedMessage(allowed)), zeroOut, nil
		}
		return handler(ctx, req, args)
	}
}

func formatScopeDeniedMessage(scopes []string) string {
	if len(scopes) == 1 {
		return fmt.Sprintf(
			"Permission Denied: Caller lacks required OAuth scope %q. "+
				"Upgrade permissions at the authorization portal or request this scope from your administrator.",
			scopes[0],
		)
	}
	quoted := make([]string, len(scopes))
	for i, s := range scopes {
		quoted[i] = strconv.Quote(s)
	}
	return fmt.Sprintf(
		"Permission Denied: Caller lacks any required OAuth scope (%s). "+
			"Upgrade permissions at the authorization portal or request one of these scopes from your administrator.",
		strings.Join(quoted, ", "),
	)
}

func normalizeOptions(opts *Options) Options {
	cfg := *opts
	cfg.ToolName = strings.TrimSpace(cfg.ToolName)
	if cfg.ToolName == "" {
		cfg.ToolName = DefaultToolName
	}
	cfg.ToolTitle = strings.TrimSpace(cfg.ToolTitle)
	if cfg.ToolTitle == "" {
		cfg.ToolTitle = DefaultToolTitle
	}
	cfg.ToolDescription = strings.TrimSpace(cfg.ToolDescription)
	if cfg.ToolDescription == "" {
		cfg.ToolDescription = DefaultToolDescription
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.MaxContextEntries <= 0 {
		cfg.MaxContextEntries = DefaultMaxContextEntries
	}
	if cfg.MaxContextTotalBytes <= 0 {
		cfg.MaxContextTotalBytes = DefaultMaxContextTotalBytes
	}
	if !cfg.RateLimit.Disabled {
		cfg.RateLimit = normalizeRateLimitConfig(cfg.RateLimit)
	}
	cfg.RequiredScopes = collectRequiredScopes(cfg.RequiredScope, cfg.RequiredScopes)
	tokenExtractor := cfg.TokenInfoExtractor
	if tokenExtractor == nil {
		tokenExtractor = sdkauth.TokenInfoFromContext
	}
	if cfg.SubjectExtractor == nil {
		cfg.SubjectExtractor = func(ctx context.Context) (string, string) {
			return subjectFromTokenInfo(tokenExtractor(ctx))
		}
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return cfg
}

func subjectFromTokenInfo(info *sdkauth.TokenInfo) (string, string) {
	if info == nil {
		return "", ""
	}
	var clientID string
	if rawClientID, ok := info.Extra["client_id"].(string); ok {
		clientID = rawClientID
	}
	return info.UserID, clientID
}

type feedbackHandler struct {
	cfg     Options
	limiter *RateLimiter
}

func newFeedbackHandler(cfg Options) *feedbackHandler {
	var limiter *RateLimiter
	if !cfg.RateLimit.Disabled {
		limiter = cfg.RateLimiter
		if limiter == nil {
			limiter = newRateLimiterWithClock(cfg.RateLimit, cfg.now)
		}
	}
	return &feedbackHandler{
		cfg:     cfg,
		limiter: limiter,
	}
}

func (h *feedbackHandler) handle(ctx context.Context, req *mcp.CallToolRequest, args Args) (*mcp.CallToolResult, *Result, error) {
	if h.cfg.Authorizer != nil {
		if err := h.cfg.Authorizer(ctx); err != nil {
			return toolErrorResult(fmt.Sprintf("Permission Denied: %s", err.Error())), nil, nil
		}
	}

	sub, clientID := h.cfg.SubjectExtractor(ctx)
	sub = sanitizeInlineField(sub, maxClientFieldLength)
	clientID = sanitizeInlineField(clientID, maxClientFieldLength)

	clientName, clientVersion := extractClientInfo(ctx, req)
	protocolVersion := extractProtocolVersion(ctx, req)

	if h.limiter != nil {
		limitKey := rateLimitCallerKey(sub, clientID)
		if !h.limiter.Allow(limitKey) {
			return toolErrorResult("Feedback rate limit exceeded. Please wait before submitting additional feedback."), nil, nil
		}
	}

	entry, validationMsg := h.buildEntry(args, clientName, clientVersion, protocolVersion, sub, clientID)
	if validationMsg != "" {
		return toolErrorResult(validationMsg), nil, nil
	}

	if err := h.cfg.Sink.Write(ctx, entry); err != nil {
		telemetry.LoggerFromContext(ctx, h.cfg.Logger).Warn("failed to write feedback entry",
			"event", "mcp_feedback_write_failed",
			"feedback_id", entry.ID,
			"category", entry.Category,
			"error", err,
		)
		return toolErrorResult("Failed to record feedback; please try again later."), nil, nil
	}

	result := &Result{
		ID:         entry.ID,
		Accepted:   true,
		Category:   entry.Category,
		ReceivedAt: entry.Timestamp.Format(time.RFC3339),
	}

	text := fmt.Sprintf("Feedback recorded (ID: %s, category: %s). Thank you for helping improve this server.", result.ID, result.Category)
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: text},
		},
	}, result, nil
}

func (h *feedbackHandler) buildEntry(
	args Args,
	clientName, clientVersion, protocolVersion, sub, clientID string,
) (Entry, string) {
	msg := strings.TrimSpace(args.Message)
	if msg == "" {
		return Entry{}, "Error: message is required and cannot be empty."
	}
	if len(msg) > h.cfg.MaxMessageBytes {
		return Entry{}, fmt.Sprintf("Error: message exceeds maximum size of %d bytes (got %d bytes).", h.cfg.MaxMessageBytes, len(msg))
	}

	category := strings.ToLower(strings.TrimSpace(args.Category))
	if category == "" {
		category = "other"
	}
	if _, ok := validCategories[category]; !ok {
		return Entry{}, fmt.Sprintf("Error: invalid category %q; must be one of bug, feature, data, ux, or other.", args.Category)
	}

	toolName := sanitizeInlineField(args.ToolName, DefaultMaxToolNameBytes)
	if len(strings.TrimSpace(args.ToolName)) > DefaultMaxToolNameBytes {
		return Entry{}, fmt.Sprintf("Error: tool_name exceeds maximum size of %d bytes.", DefaultMaxToolNameBytes)
	}

	var rating *int
	if args.Rating != nil {
		ratingVal := *args.Rating
		if ratingVal < 1 || ratingVal > 5 {
			return Entry{}, fmt.Sprintf("Error: rating %d is out of range; must be between 1 and 5.", ratingVal)
		}
		rating = &ratingVal
	}

	cleanContext, ctxErr := validateContextMap(args.Context, h.cfg.MaxContextEntries, h.cfg.MaxContextTotalBytes)
	if ctxErr != "" {
		return Entry{}, ctxErr
	}

	now := h.cfg.now().UTC()
	return Entry{
		ID:              newFeedbackID(),
		Timestamp:       now,
		Message:         msg,
		Category:        category,
		ToolName:        toolName,
		Rating:          rating,
		Context:         cleanContext,
		ClientName:      clientName,
		ClientVersion:   clientVersion,
		ProtocolVersion: protocolVersion,
		ServerName:      sanitizeInlineField(h.cfg.ServerName, maxClientFieldLength),
		ServerVersion:   sanitizeInlineField(h.cfg.ServerVersion, maxClientFieldLength),
		Subject:         sub,
		ClientID:        clientID,
	}, ""
}

func validateContextMap(raw map[string]string, maxEntries, maxTotalBytes int) (map[string]string, string) {
	if len(raw) == 0 {
		return nil, ""
	}
	if len(raw) > maxEntries {
		return nil, fmt.Sprintf("Error: context contains %d entries; maximum allowed is %d.", len(raw), maxEntries)
	}
	cleaned := make(map[string]string, len(raw))
	totalBytes := 0
	for k, v := range raw {
		trimmedKey := strings.TrimSpace(k)
		if trimmedKey == "" {
			return nil, "Error: context keys cannot be empty."
		}
		if len(trimmedKey) > DefaultMaxContextKeyBytes {
			return nil, fmt.Sprintf("Error: context key %q exceeds maximum size of %d bytes.", trimmedKey, DefaultMaxContextKeyBytes)
		}
		trimmedVal := strings.TrimSpace(v)
		if len(trimmedVal) > DefaultMaxContextValueBytes {
			return nil, fmt.Sprintf("Error: context value for %q exceeds maximum size of %d bytes.", trimmedKey, DefaultMaxContextValueBytes)
		}
		cleanKey := sanitizeInlineField(trimmedKey, DefaultMaxContextKeyBytes)
		cleanVal := sanitizeInlineField(trimmedVal, DefaultMaxContextValueBytes)
		if cleanKey == "" {
			return nil, "Error: context keys cannot be empty."
		}
		totalBytes += len(cleanKey) + len(cleanVal)
		if totalBytes > maxTotalBytes {
			return nil, fmt.Sprintf("Error: context total size exceeds maximum of %d bytes.", maxTotalBytes)
		}
		cleaned[cleanKey] = cleanVal
	}
	return maps.Clone(cleaned), ""
}

func toolErrorResult(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: message},
		},
		IsError: true,
	}
}

func newFeedbackID() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("fb_%d", time.Now().UnixNano())
	}
	return "fb_" + hex.EncodeToString(raw[:])
}

func rateLimitCallerKey(sub, clientID string) string {
	if sub != "" {
		return "sub:" + sub
	}
	if clientID != "" {
		return "cid:" + clientID
	}
	return "anonymous"
}

func extractClientInfo(ctx context.Context, req *mcp.CallToolRequest) (string, string) {
	if req != nil {
		if mcp.HasParams(req) {
			if meta := req.GetParams().GetMeta(); meta != nil {
				if name, ver := parseClientInfoValue(meta[clientInfoMetaKey]); name != "" {
					return name, ver
				}
			}
		}
		if req.Session != nil {
			if initParams := req.Session.InitializeParams(); initParams != nil && initParams.ClientInfo != nil {
				return sanitizeInlineField(initParams.ClientInfo.Name, maxClientFieldLength),
					sanitizeInlineField(initParams.ClientInfo.Version, maxClientFieldLength)
			}
		}
	}
	return sanitizeInlineField(telemetry.ClientFallbackFromContext(ctx), maxClientFieldLength), ""
}

func extractProtocolVersion(ctx context.Context, req *mcp.CallToolRequest) string {
	if protoVer := telemetry.ProtocolVersionFromContext(ctx); protoVer != "" {
		return sanitizeInlineField(protoVer, maxClientFieldLength)
	}
	if req != nil && req.Session != nil {
		if initParams := req.Session.InitializeParams(); initParams != nil && initParams.ProtocolVersion != "" {
			return sanitizeInlineField(initParams.ProtocolVersion, maxClientFieldLength)
		}
	}
	return ""
}

func parseClientInfoValue(raw any) (string, string) {
	switch ci := raw.(type) {
	case map[string]any:
		name, _ := ci["name"].(string)
		ver, _ := ci["version"].(string)
		return sanitizeInlineField(name, maxClientFieldLength), sanitizeInlineField(ver, maxClientFieldLength)
	case *mcp.Implementation:
		if ci == nil {
			return "", ""
		}
		return sanitizeInlineField(ci.Name, maxClientFieldLength), sanitizeInlineField(ci.Version, maxClientFieldLength)
	case mcp.Implementation:
		return sanitizeInlineField(ci.Name, maxClientFieldLength), sanitizeInlineField(ci.Version, maxClientFieldLength)
	}
	return "", ""
}

func sanitizeInlineField(raw string, maxBytes int) string {
	s := strings.TrimSpace(raw)
	if s == "" || maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		clean := true
		for _, r := range s {
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
				clean = false
				break
			}
		}
		if clean {
			return s
		}
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if b.Len()+size > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

type callerBucket struct {
	key    string
	tokens float64
	last   time.Time
}

// keyRateLimiter is a bounded O(1) LRU token-bucket rate limiter keyed by
// caller identity, mirroring netsec.IPRateLimiter's overflow protection.
type keyRateLimiter struct {
	mu           sync.Mutex
	refillPerSec float64
	burst        float64
	maxEntries   int
	staleAge     time.Duration
	now          func() time.Time
	buckets      map[string]*list.Element
	lru          *list.List
	overflow     *callerBucket
}

func newKeyRateLimiter(refillPerSec, burst float64, maxEntries int, now func() time.Time) *keyRateLimiter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxRateLimitEntries
	}
	if now == nil {
		now = time.Now
	}
	return &keyRateLimiter{
		refillPerSec: refillPerSec,
		burst:        burst,
		maxEntries:   maxEntries,
		staleAge:     defaultStaleKeyAge,
		now:          now,
		buckets:      make(map[string]*list.Element),
		lru:          list.New(),
	}
}

func (l *keyRateLimiter) allow(key string) bool {
	if l == nil || l.burst <= 0 {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if elem, ok := l.buckets[key]; ok {
		b := elem.Value.(*callerBucket)
		l.lru.MoveToFront(elem)
		return l.consumeLocked(b, now)
	}

	if len(l.buckets) >= l.maxEntries {
		tail := l.lru.Back()
		if tail != nil {
			oldest := tail.Value.(*callerBucket)
			if now.Sub(oldest.last) >= l.staleAge {
				l.lru.Remove(tail)
				delete(l.buckets, oldest.key)
			}
		}
	}

	if len(l.buckets) >= l.maxEntries {
		if l.overflow == nil {
			l.overflow = &callerBucket{key: "_overflow", tokens: l.burst, last: now}
		}
		return l.consumeLocked(l.overflow, now)
	}

	b := &callerBucket{key: key, tokens: l.burst - 1, last: now}
	l.buckets[key] = l.lru.PushFront(b)
	return true
}

func (l *keyRateLimiter) consumeLocked(b *callerBucket, now time.Time) bool {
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
