// Package telemetry provides Cloud Logging compatible JSON slog formatting,
// X-Cloud-Trace-Context and W3C traceparent correlation (trace, spanId, and
// trace_sampled), canonical MCP receiving middleware
// (event="mcp_request_completed"), stateless server log-level filtering, and
// an opt-in ServerHooks extension seam for downstream OpenTelemetry wiring.
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ghchinoy/mcpkit/netsec"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// TransportStreamableHTTP identifies the MCP Streamable HTTP transport.
	TransportStreamableHTTP = "streamable-http"

	// TransportLegacySSE identifies the deprecated MCP SSE transport.
	TransportLegacySSE = "sse"

	// TransportStdio identifies the MCP stdio transport for CLI and local servers.
	TransportStdio = "stdio"

	clientInfoMetaKey    = "io.modelcontextprotocol/clientInfo"
	maxClientFieldLength = 64
	maxRequestAttrs      = 32
)

// ServerHooks defines optional extension seams so downstream servers can attach
// OpenTelemetry (for example otelhttp, OTel spans, and histograms) or custom
// middleware without adding telemetry exporters to core dependencies.
type ServerHooks struct {
	HTTPMiddleware func(http.Handler) http.Handler
	MCPMiddleware  mcp.Middleware
}

// NewLogger returns a Cloud Logging compatible JSON slog.Logger on stdout when
// K_SERVICE is set (Cloud Run) or LOG_FORMAT=json is configured. Otherwise it
// returns a human-readable text logger on stderr for local development.
func NewLogger() *slog.Logger {
	return newLoggerForWriters(os.Stdout, os.Stderr)
}

// NewStderrLogger returns a slog.Logger guaranteed to write exclusively to
// os.Stderr even when K_SERVICE or LOG_FORMAT=json is set. Use this in stdio
// MCP servers so diagnostic output never corrupts JSON-RPC framing on stdout.
func NewStderrLogger() *slog.Logger {
	return newLoggerForWriters(os.Stderr, os.Stderr)
}

func newLoggerForWriters(jsonWriter, textWriter io.Writer) *slog.Logger {
	useJSON := strings.TrimSpace(os.Getenv("K_SERVICE")) != "" ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("LOG_FORMAT")), "json")
	if useJSON {
		return NewCloudLoggingLogger(jsonWriter, slog.LevelInfo)
	}
	return slog.New(slog.NewTextHandler(textWriter, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// NewCloudLoggingLogger creates a JSON slog.Logger formatted for Google Cloud
// Logging, mapping slog's "level" to "severity" (WARN -> WARNING) and "msg" to
// "message".
func NewCloudLoggingLogger(w io.Writer, level slog.Leveler) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.LevelKey:
				a.Key = "severity"
				if lvl, ok := a.Value.Any().(slog.Level); ok {
					a.Value = slog.StringValue(cloudLoggingSeverity(lvl))
				}
			case slog.MessageKey:
				a.Key = "message"
			}
			return a
		},
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func cloudLoggingSeverity(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return "DEBUG"
	case level < slog.LevelWarn:
		return "INFO"
	case level < slog.LevelError:
		return "WARNING"
	default:
		return "ERROR"
	}
}

type minLevelHandler struct {
	next slog.Handler
	min  slog.Level
}

func (h *minLevelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.min && h.next.Enabled(ctx, level)
}

func (h *minLevelHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.next.Handle(ctx, r)
}

func (h *minLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &minLevelHandler{next: h.next.WithAttrs(attrs), min: h.min}
}

func (h *minLevelHandler) WithGroup(name string) slog.Handler {
	return &minLevelHandler{next: h.next.WithGroup(name), min: h.min}
}

// WithMinLevel returns a logger backed by base's handler that drops records
// below min while preserving base's formatting and attributes.
func WithMinLevel(base *slog.Logger, min slog.Level) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	return slog.New(&minLevelHandler{next: base.Handler(), min: min})
}

// StatelessServerLogger returns a LevelWarn wrapper around base suitable for
// mcp.ServerOptions.Logger and mcp.StreamableHTTPOptions.Logger in stateless
// deployments. It suppresses ephemeral per-request "server session connected /
// disconnected" INFO chatter while keeping canonical mcp_request_completed
// events on base at INFO.
func StatelessServerLogger(base *slog.Logger) *slog.Logger {
	return WithMinLevel(base, slog.LevelWarn)
}

// NormalizeTraceID validates that raw is a 32-character non-zero hexadecimal
// Cloud Trace ID and returns it normalized to lowercase ASCII hex.
func NormalizeTraceID(raw string) (string, bool) {
	return normalizeHexID(raw, 32)
}

// NormalizeSpanID validates that raw is a 16-character non-zero hexadecimal
// Cloud Trace / W3C span ID and returns it normalized to lowercase ASCII hex.
func NormalizeSpanID(raw string) (string, bool) {
	return normalizeHexID(raw, 16)
}

func normalizeHexID(raw string, wantLen int) (string, bool) {
	if len(raw) != wantLen {
		return "", false
	}
	var buf [32]byte
	nonZero := false
	for i := range wantLen {
		c := raw[i]
		switch {
		case c >= '0' && c <= '9':
			if c != '0' {
				nonZero = true
			}
			buf[i] = c
		case c >= 'a' && c <= 'f':
			nonZero = true
			buf[i] = c
		case c >= 'A' && c <= 'F':
			nonZero = true
			buf[i] = c + ('a' - 'A')
		default:
			return "", false
		}
	}
	if !nonZero {
		return "", false
	}
	return string(buf[:wantLen]), true
}

type traceContext struct {
	traceID    string
	spanID     string
	sampled    bool
	hasSampled bool
}

func parseTraceContext(r *http.Request) (traceContext, bool) {
	if tc, ok := parseCloudTraceContext(r.Header.Get("X-Cloud-Trace-Context")); ok {
		return tc, true
	}
	return parseW3CTraceparent(r.Header.Get("traceparent"))
}

// parseCloudTraceContext parses GCP's X-Cloud-Trace-Context header:
// "<TRACE_ID>[/<SPAN_ID>][;o=<TRACE_TRUE>]".
// SPAN_ID is an unsigned 64-bit decimal integer, formatted as 16-char lowercase
// zero-padded hex for Cloud Logging's logging.googleapis.com/spanId field.
func parseCloudTraceContext(raw string) (traceContext, bool) {
	header := strings.TrimSpace(raw)
	if header == "" {
		return traceContext{}, false
	}
	mainPart, optsPart, hasOpts := strings.Cut(header, ";")
	rawTrace, rawSpan, hasSpan := strings.Cut(mainPart, "/")

	traceID, ok := NormalizeTraceID(strings.TrimSpace(rawTrace))
	if !ok {
		return traceContext{}, false
	}
	tc := traceContext{traceID: traceID}

	if hasSpan {
		trimmedSpan := strings.TrimSpace(rawSpan)
		if spanVal, err := strconv.ParseUint(trimmedSpan, 10, 64); err == nil && spanVal != 0 {
			tc.spanID = fmt.Sprintf("%016x", spanVal)
		}
	}

	if hasOpts {
		for opt := range strings.SplitSeq(optsPart, ";") {
			k, v, found := strings.Cut(strings.TrimSpace(opt), "=")
			if !found || strings.TrimSpace(k) != "o" {
				continue
			}
			switch strings.TrimSpace(v) {
			case "1":
				tc.sampled = true
				tc.hasSampled = true
			case "0":
				tc.sampled = false
				tc.hasSampled = true
			}
		}
	}
	return tc, true
}

// parseW3CTraceparent parses W3C Trace Context traceparent headers:
// "<version>-<32-hex-trace>-<16-hex-span>-<2-hex-flags>".
func parseW3CTraceparent(raw string) (traceContext, bool) {
	header := strings.TrimSpace(raw)
	if header == "" {
		return traceContext{}, false
	}
	parts := strings.Split(header, "-")
	if len(parts) < 4 {
		return traceContext{}, false
	}
	version, ok := parseHexByte(parts[0])
	if !ok || version == 0xff {
		return traceContext{}, false
	}
	if version == 0x00 && len(parts) != 4 {
		return traceContext{}, false
	}
	traceID, ok := NormalizeTraceID(parts[1])
	if !ok {
		return traceContext{}, false
	}
	spanID, ok := NormalizeSpanID(parts[2])
	if !ok {
		return traceContext{}, false
	}
	flags, ok := parseHexByte(parts[3])
	if !ok {
		return traceContext{}, false
	}
	return traceContext{
		traceID:    traceID,
		spanID:     spanID,
		sampled:    (flags & 0x01) != 0,
		hasSampled: true,
	}, true
}

func parseHexByte(raw string) (byte, bool) {
	if len(raw) != 2 {
		return 0, false
	}
	val, err := strconv.ParseUint(raw, 16, 8)
	if err != nil {
		return 0, false
	}
	return byte(val), true
}

func defaultTraceProjectID() string {
	if p := strings.TrimSpace(os.Getenv("CLOUD_TRACE_PROJECT")); p != "" {
		return p
	}
	return strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_PROJECT"))
}

type requestLoggerConfig struct {
	base             *slog.Logger
	trustedProxyHops int
	traceProjectID   string
	traceProjectSet  bool
}

// RequestLoggerOption configures RequestLogger extraction behavior.
type RequestLoggerOption func(*requestLoggerConfig)

// WithBaseLogger sets the base slog.Logger (defaults to slog.Default()).
func WithBaseLogger(logger *slog.Logger) RequestLoggerOption {
	return func(c *requestLoggerConfig) {
		c.base = logger
	}
}

// WithTrustedProxyHops sets the X-Forwarded-For hop count for remoteIP logging.
func WithTrustedProxyHops(hops int) RequestLoggerOption {
	return func(c *requestLoggerConfig) {
		if hops < 0 {
			hops = 0
		}
		c.trustedProxyHops = hops
	}
}

// WithTraceProjectID overrides the GCP project ID used to format
// logging.googleapis.com/trace. When unset, CLOUD_TRACE_PROJECT and
// GOOGLE_CLOUD_PROJECT environment variables are consulted.
func WithTraceProjectID(projectID string) RequestLoggerOption {
	return func(c *requestLoggerConfig) {
		c.traceProjectID = strings.TrimSpace(projectID)
		c.traceProjectSet = true
	}
}

// NewRequestLoggerFunc pre-resolves immutable logger configuration (base
// logger, trusted proxy hops, and Cloud Trace project ID) once at startup and
// returns a low-allocation per-request logger builder.
func NewRequestLoggerFunc(opts ...RequestLoggerOption) func(*http.Request) *slog.Logger {
	cfg := requestLoggerConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	base := cfg.base
	if base == nil {
		base = slog.Default()
	}
	proj := cfg.traceProjectID
	if !cfg.traceProjectSet {
		proj = defaultTraceProjectID()
	}
	hops := cfg.trustedProxyHops
	return func(r *http.Request) *slog.Logger {
		return buildRequestLogger(base, r, hops, proj)
	}
}

// RequestLogger returns a slog.Logger enriched with remoteIP, path, and
// Cloud Trace correlation fields (trace, spanId, and trace_sampled) extracted
// from X-Cloud-Trace-Context or W3C traceparent when valid.
func RequestLogger(r *http.Request, opts ...RequestLoggerOption) *slog.Logger {
	cfg := requestLoggerConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	base := cfg.base
	if base == nil {
		base = slog.Default()
	}
	proj := cfg.traceProjectID
	if !cfg.traceProjectSet {
		proj = defaultTraceProjectID()
	}
	return buildRequestLogger(base, r, cfg.trustedProxyHops, proj)
}

func buildRequestLogger(base *slog.Logger, r *http.Request, hops int, proj string) *slog.Logger {
	if r == nil {
		return base
	}
	attrs := make([]any, 0, 10)
	attrs = append(attrs,
		"remoteIP", netsec.ClientIP(r, hops),
		"path", r.URL.Path,
	)
	if tc, ok := parseTraceContext(r); ok {
		attrs = appendTraceAttrs(attrs, tc, proj)
	}
	return base.With(attrs...)
}

func appendTraceAttrs(attrs []any, tc traceContext, proj string) []any {
	if proj != "" {
		attrs = append(attrs, "logging.googleapis.com/trace", "projects/"+proj+"/traces/"+tc.traceID)
		if tc.spanID != "" {
			attrs = append(attrs, "logging.googleapis.com/spanId", tc.spanID)
		}
		if tc.hasSampled {
			attrs = append(attrs, "logging.googleapis.com/trace_sampled", tc.sampled)
		}
		return attrs
	}
	attrs = append(attrs, "traceId", tc.traceID)
	if tc.spanID != "" {
		attrs = append(attrs, "spanId", tc.spanID)
	}
	if tc.hasSampled {
		attrs = append(attrs, "traceSampled", tc.sampled)
	}
	return attrs
}

type contextKey int

const (
	loggerContextKey contextKey = iota
	transportContextKey
	protocolVersionContextKey
	clientFallbackContextKey
	requestAttrsContextKey
)

var reservedCanonicalKeys = map[string]struct{}{
	"event":            {},
	"method":           {},
	"transport":        {},
	"duration_ms":      {},
	"duration_us":      {},
	"is_error":         {},
	"ok":               {},
	"severity":         {},
	"message":          {},
	"level":            {},
	"msg":              {},
	"time":             {},
	"protocol_version": {},
	"client_name":      {},
	"client_version":   {},
	"tool":             {},
	"prompt":           {},
	"resource":         {},
	"sub":              {},
	"client_id":        {},
}

type requestAttrCollector struct {
	mu    sync.Mutex
	attrs []slog.Attr
}

func (c *requestAttrCollector) add(attrs ...slog.Attr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range attrs {
		if a.Key == "" || isReservedCanonicalKey(a.Key) {
			continue
		}
		replaced := false
		for i, existing := range c.attrs {
			if existing.Key == a.Key {
				c.attrs[i] = a
				replaced = true
				break
			}
		}
		if !replaced && len(c.attrs) < maxRequestAttrs {
			c.attrs = append(c.attrs, a)
		}
	}
}

func (c *requestAttrCollector) snapshot() []slog.Attr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.attrs) == 0 {
		return nil
	}
	out := make([]slog.Attr, len(c.attrs))
	copy(out, c.attrs)
	return out
}

func isReservedCanonicalKey(key string) bool {
	if _, reserved := reservedCanonicalKeys[key]; reserved {
		return true
	}
	return strings.HasPrefix(key, "logging.googleapis.com/")
}

// AddAttrs attaches low-cardinality domain slog attributes to the active MCP
// request context so MCPTelemetryMiddleware flushes them onto the single
// canonical mcp_request_completed log entry.
//
// AddAttrs is safe for concurrent use by sub-goroutines, ignores reserved
// canonical telemetry keys, caps stored attributes at 32 per request, and acts
// as a safe no-op when called outside MCPTelemetryMiddleware.
func AddAttrs(ctx context.Context, attrs ...slog.Attr) {
	if ctx == nil || len(attrs) == 0 {
		return
	}
	if c, ok := ctx.Value(requestAttrsContextKey).(*requestAttrCollector); ok && c != nil {
		c.add(attrs...)
	}
}

// ContextWithLogger attaches a request-scoped slog.Logger to ctx.
func ContextWithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerContextKey, logger)
}

// LoggerFromContext retrieves the request-scoped logger from ctx, falling back
// to fallback and then slog.Default().
func LoggerFromContext(ctx context.Context, fallback *slog.Logger) *slog.Logger {
	if ctx != nil {
		if l, ok := ctx.Value(loggerContextKey).(*slog.Logger); ok && l != nil {
			return l
		}
	}
	if fallback != nil {
		return fallback
	}
	return slog.Default()
}

// ContextWithTransport records the active MCP transport label on ctx.
func ContextWithTransport(ctx context.Context, transport string) context.Context {
	return context.WithValue(ctx, transportContextKey, transport)
}

// TransportFromContext returns the active MCP transport label from ctx, or "unknown".
func TransportFromContext(ctx context.Context) string {
	if ctx != nil {
		if t, ok := ctx.Value(transportContextKey).(string); ok && t != "" {
			return t
		}
	}
	return "unknown"
}

// ContextWithProtocolVersion records the negotiated MCP-Protocol-Version header on ctx.
func ContextWithProtocolVersion(ctx context.Context, version string) context.Context {
	return context.WithValue(ctx, protocolVersionContextKey, version)
}

// ProtocolVersionFromContext returns the MCP-Protocol-Version recorded on ctx.
func ProtocolVersionFromContext(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value(protocolVersionContextKey).(string); ok {
			return v
		}
	}
	return ""
}

// ContextWithClientFallback attaches a low-cardinality fallback client label
// (typically derived via UserAgentProduct) used by MCPTelemetryMiddleware only
// when MCP clientInfo is absent (such as curl probes or 2025-xx stateless calls).
func ContextWithClientFallback(ctx context.Context, name string) context.Context {
	clean := sanitizeClientField(name)
	if clean == "" {
		return ctx
	}
	return context.WithValue(ctx, clientFallbackContextKey, clean)
}

// ClientFallbackFromContext retrieves the fallback client label recorded on ctx.
func ClientFallbackFromContext(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value(clientFallbackContextKey).(string); ok {
			return v
		}
	}
	return ""
}

// UserAgentProduct extracts the sanitized first product token (before "/" or
// whitespace) from an HTTP User-Agent header (e.g. "curl/8.7.1" -> "curl").
func UserAgentProduct(userAgent string) string {
	s := strings.TrimSpace(userAgent)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, " \t/"); i >= 0 {
		s = s[:i]
	}
	return sanitizeClientField(s)
}

func sanitizeClientField(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	clean := len(s) <= maxClientFieldLength
	if clean {
		for i := range len(s) {
			c := s[i]
			if c < 0x20 || c >= 0x7f {
				clean = false
				break
			}
		}
		if clean {
			return s
		}
	}
	var b strings.Builder
	b.Grow(min(len(s), maxClientFieldLength))
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			continue
		}
		b.WriteByte(c)
		if b.Len() >= maxClientFieldLength {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func extractClientInfo(req mcp.Request) (string, string) {
	if req == nil {
		return "", ""
	}
	if mcp.HasParams(req) {
		params := req.GetParams()
		// 1. MCP 2026-07-28 per-request _meta["io.modelcontextprotocol/clientInfo"].
		if meta := params.GetMeta(); meta != nil {
			if name, ver := parseClientInfoValue(meta[clientInfoMetaKey]); name != "" {
				return name, ver
			}
		}
		// 2. initialize RPC params carry ClientInfo directly.
		if initParams, ok := params.(*mcp.InitializeParams); ok && initParams != nil && initParams.ClientInfo != nil {
			return sanitizeClientField(initParams.ClientInfo.Name), sanitizeClientField(initParams.ClientInfo.Version)
		}
	}
	// 3. Stateful or legacy SSE ServerSession initialize state.
	if ss, ok := req.GetSession().(*mcp.ServerSession); ok && ss != nil {
		if initParams := ss.InitializeParams(); initParams != nil && initParams.ClientInfo != nil {
			return sanitizeClientField(initParams.ClientInfo.Name), sanitizeClientField(initParams.ClientInfo.Version)
		}
	}
	return "", ""
}

func parseClientInfoValue(v any) (string, string) {
	switch ci := v.(type) {
	case map[string]any:
		name, _ := ci["name"].(string)
		ver, _ := ci["version"].(string)
		return sanitizeClientField(name), sanitizeClientField(ver)
	case *mcp.Implementation:
		if ci == nil {
			return "", ""
		}
		return sanitizeClientField(ci.Name), sanitizeClientField(ci.Version)
	case mcp.Implementation:
		return sanitizeClientField(ci.Name), sanitizeClientField(ci.Version)
	}
	return "", ""
}

// MCPTelemetryMiddleware returns a go-sdk receiving middleware that emits one
// canonical structured completion event (event="mcp_request_completed") across
// Streamable HTTP, legacy SSE, and stdio transports.
func MCPTelemetryMiddleware(fallbackLogger *slog.Logger) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			collector := &requestAttrCollector{}
			ctx = context.WithValue(ctx, requestAttrsContextKey, collector)

			start := time.Now()
			res, err := next(ctx, method, req)
			elapsed := time.Since(start)

			isError := err != nil
			if !isError {
				if callRes, ok := res.(*mcp.CallToolResult); ok && callRes != nil && callRes.IsError {
					isError = true
				}
			}

			attrs := []any{
				"event", "mcp_request_completed",
				"method", method,
				"transport", TransportFromContext(ctx),
				"duration_ms", elapsed.Milliseconds(),
				"duration_us", elapsed.Microseconds(),
				"is_error", isError,
				"ok", !isError,
			}

			if protoVer := ProtocolVersionFromContext(ctx); protoVer != "" {
				attrs = append(attrs, "protocol_version", protoVer)
			}

			clientName, clientVersion := extractClientInfo(req)
			if clientName == "" {
				clientName = ClientFallbackFromContext(ctx)
			}
			if clientName != "" {
				attrs = append(attrs, "client_name", clientName)
			}
			if clientVersion != "" {
				attrs = append(attrs, "client_version", clientVersion)
			}

			if req != nil && mcp.HasParams(req) {
				attrs = appendTargetAttrs(attrs, req.GetParams())
			}

			if info := sdkauth.TokenInfoFromContext(ctx); info != nil {
				if info.UserID != "" {
					attrs = append(attrs, "sub", info.UserID)
				}
				if cid, ok := info.Extra["client_id"].(string); ok && cid != "" {
					attrs = append(attrs, "client_id", cid)
				}
			}

			for _, domainAttr := range collector.snapshot() {
				attrs = append(attrs, domainAttr)
			}

			logger := LoggerFromContext(ctx, fallbackLogger)
			level, msg := slog.LevelInfo, "mcp request completed"
			if isError {
				level, msg = slog.LevelWarn, "mcp request completed with error"
			}
			logger.Log(ctx, level, msg, attrs...)

			return res, err
		}
	}
}

func appendTargetAttrs(attrs []any, params mcp.Params) []any {
	switch p := params.(type) {
	case *mcp.CallToolParamsRaw:
		if p != nil && p.Name != "" {
			return append(attrs, "tool", p.Name)
		}
	case *mcp.CallToolParams:
		if p != nil && p.Name != "" {
			return append(attrs, "tool", p.Name)
		}
	case *mcp.GetPromptParams:
		if p != nil && p.Name != "" {
			return append(attrs, "prompt", p.Name)
		}
	case *mcp.ReadResourceParams:
		if p != nil && p.URI != "" {
			return append(attrs, "resource", p.URI)
		}
	}
	return attrs
}
