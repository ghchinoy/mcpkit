// Package telemetry provides Cloud Logging compatible JSON slog formatting,
// X-Cloud-Trace-Context correlation, canonical MCP receiving middleware
// (event="mcp_request_completed"), and an opt-in ServerHooks extension seam
// for downstream OpenTelemetry instrumentation.
package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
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
	useJSON := strings.TrimSpace(os.Getenv("K_SERVICE")) != "" ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("LOG_FORMAT")), "json")
	if useJSON {
		return NewCloudLoggingLogger(os.Stdout, slog.LevelInfo)
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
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

// NormalizeTraceID validates that raw is a 32-character non-zero hexadecimal
// Cloud Trace ID and returns it normalized to lowercase ASCII hex.
func NormalizeTraceID(raw string) (string, bool) {
	if len(raw) != 32 {
		return "", false
	}
	var buf [32]byte
	nonZero := false
	for i := range 32 {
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
	return string(buf[:]), true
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

// RequestLogger returns a slog.Logger enriched with remoteIP, path, and
// Cloud Trace correlation fields extracted from X-Cloud-Trace-Context when valid.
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
	if r == nil {
		return base
	}

	proj := cfg.traceProjectID
	if !cfg.traceProjectSet {
		proj = defaultTraceProjectID()
	}

	attrs := []any{
		"remoteIP", netsec.ClientIP(r, cfg.trustedProxyHops),
		"path", r.URL.Path,
	}
	if traceHeader := strings.TrimSpace(r.Header.Get("X-Cloud-Trace-Context")); traceHeader != "" {
		traceID, _, _ := strings.Cut(traceHeader, "/")
		if traceID, ok := NormalizeTraceID(strings.TrimSpace(traceID)); ok {
			key, val := "traceId", traceID
			if proj != "" {
				key = "logging.googleapis.com/trace"
				val = "projects/" + proj + "/traces/" + traceID
			}
			attrs = append(attrs, key, val)
		}
	}
	return base.With(attrs...)
}

type contextKey int

const (
	loggerContextKey contextKey = iota
	transportContextKey
	protocolVersionContextKey
)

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

// MCPTelemetryMiddleware returns a go-sdk receiving middleware that emits one
// canonical structured completion event (event="mcp_request_completed") across
// both Streamable HTTP and legacy SSE transports.
func MCPTelemetryMiddleware(fallbackLogger *slog.Logger) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			start := time.Now()
			res, err := next(ctx, method, req)
			durationMs := time.Since(start).Milliseconds()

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
				"duration_ms", durationMs,
				"is_error", isError,
				"ok", !isError,
			}

			if protoVer := ProtocolVersionFromContext(ctx); protoVer != "" {
				attrs = append(attrs, "protocol_version", protoVer)
			}

			if req != nil {
				switch p := req.GetParams().(type) {
				case *mcp.CallToolParamsRaw:
					if p != nil && p.Name != "" {
						attrs = append(attrs, "tool", p.Name)
					}
				case *mcp.CallToolParams:
					if p != nil && p.Name != "" {
						attrs = append(attrs, "tool", p.Name)
					}
				case *mcp.GetPromptParams:
					if p != nil && p.Name != "" {
						attrs = append(attrs, "prompt", p.Name)
					}
				case *mcp.ReadResourceParams:
					if p != nil && p.URI != "" {
						attrs = append(attrs, "resource", p.URI)
					}
				}
			}

			if info := sdkauth.TokenInfoFromContext(ctx); info != nil {
				if info.UserID != "" {
					attrs = append(attrs, "sub", info.UserID)
				}
				if cid, ok := info.Extra["client_id"].(string); ok && cid != "" {
					attrs = append(attrs, "client_id", cid)
				}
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
