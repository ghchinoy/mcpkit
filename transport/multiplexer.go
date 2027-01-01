// Package transport provides a dual-transport MCP HTTP multiplexer (stateless
// Streamable HTTP plus legacy SSE fallback) and an HTTP server constructor
// configured with WriteTimeout: 0 for long-lived MCP streams.
package transport

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// DefaultStreamKeepAlive is the default SSE comment heartbeat interval used
// by StreamableHTTPHandler without issuing server-to-client JSON-RPC pings.
const DefaultStreamKeepAlive = 25 * time.Second

// DefaultMaxHeaderBytes caps HTTP request headers on servers created by
// NewHTTPServer (1 MiB).
const DefaultMaxHeaderBytes = 1 << 20

// MultiplexerOptions configures NewMultiplexer.
type MultiplexerOptions struct {
	Logger                 *slog.Logger
	TrustedProxyHops       int
	TraceProjectID         string
	StreamKeepAlive        time.Duration
	DisableXAccelBuffering bool
	// JSONResponse opts into plain application/json responses for stateless
	// Streamable HTTP POST requests instead of text/event-stream SSE framing.
	// Defaults to false to preserve SSE framing and server-initiated progress
	// notifications.
	JSONResponse bool
}

// Multiplexer routes incoming HTTP requests to either the stateless Streamable
// HTTP transport (MCP 2026-07-28 and 2025-xx clients) or the legacy SSE
// transport during its SEP-2596 deprecation window.
type Multiplexer struct {
	requestLogger          func(*http.Request) *slog.Logger
	disableXAccelBuffering bool
	jsonResponse           bool
	sseHandler             http.Handler
	streamableHandler      http.Handler
}

// NewMultiplexer creates a dual-transport MCP HTTP handler configured with
// Stateless: true, PropagateRequestCancellation: true, StreamKeepAlive, and
// debug-level OnRequestSummary logging.
func NewMultiplexer(getServer func(*http.Request) *mcp.Server, opts *MultiplexerOptions) *Multiplexer {
	var cfg MultiplexerOptions
	if opts != nil {
		cfg = *opts
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.StreamKeepAlive <= 0 {
		cfg.StreamKeepAlive = DefaultStreamKeepAlive
	}
	if cfg.TrustedProxyHops < 0 {
		cfg.TrustedProxyHops = 0
	}

	logger := cfg.Logger
	reqOpts := []telemetry.RequestLoggerOption{
		telemetry.WithBaseLogger(logger),
		telemetry.WithTrustedProxyHops(cfg.TrustedProxyHops),
	}
	if cfg.TraceProjectID != "" {
		reqOpts = append(reqOpts, telemetry.WithTraceProjectID(cfg.TraceProjectID))
	}

	return &Multiplexer{
		requestLogger:          telemetry.NewRequestLoggerFunc(reqOpts...),
		disableXAccelBuffering: cfg.DisableXAccelBuffering,
		jsonResponse:           cfg.JSONResponse,
		sseHandler:             mcp.NewSSEHandler(getServer, nil),
		streamableHandler: mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 cfg.JSONResponse,
			Logger:                       telemetry.StatelessServerLogger(logger),
			PropagateRequestCancellation: true,
			StreamKeepAlive:              cfg.StreamKeepAlive,
			OnRequestSummary: func(ctx context.Context, summary mcp.StreamableHTTPRequestSummary) {
				telemetry.LoggerFromContext(ctx, logger).Debug("mcp streamable pre-dispatch summary",
					"method", summary.Method,
					"is_notification", summary.IsNotification,
					"is_response", summary.IsResponse,
				)
			},
		}),
	}
}

func (m *Multiplexer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := telemetry.ContextWithLogger(r.Context(), m.requestLogger(r))
	if protoVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); protoVer != "" {
		ctx = telemetry.ContextWithProtocolVersion(ctx, protoVer)
	}
	if uaProduct := telemetry.UserAgentProduct(r.UserAgent()); uaProduct != "" {
		ctx = telemetry.ContextWithClientFallback(ctx, uaProduct)
	}

	if !m.disableXAccelBuffering && r.Method == http.MethodGet {
		w.Header().Set("X-Accel-Buffering", "no")
	}

	// 1. Allow GET clients to explicitly force legacy SSE mode via header.
	//    Restricted to GET so Streamable-HTTP POST handshakes are never misrouted.
	if r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("X-Mcp-Force-Sse"), "true") {
		m.sseHandler.ServeHTTP(w, r.WithContext(telemetry.ContextWithTransport(ctx, telemetry.TransportLegacySSE)))
		return
	}

	// 2. Route to Streamable HTTP before parsing URL queries when headers or
	//    HTTP method unambiguously identify Streamable HTTP (avoids per-request
	//    query-map allocations on the hot POST /mcp path).
	if r.Header.Get("MCP-Protocol-Version") != "" ||
		r.Header.Get("Mcp-Session-Id") != "" ||
		r.Method == http.MethodDelete ||
		(r.Method == http.MethodPost && r.URL.RawQuery == "") {
		m.serveStreamable(w, r, ctx)
		return
	}

	// 3. For POST requests with a query string, check for legacy SSE sessionId
	//    query parameter (case-insensitive).
	if r.Method == http.MethodPost {
		hasSessionID := false
		for k := range r.URL.Query() {
			if strings.EqualFold(k, "sessionid") {
				hasSessionID = true
				break
			}
		}
		if !hasSessionID {
			m.serveStreamable(w, r, ctx)
			return
		}
	}

	// 4. Default fallback: Legacy Server-Sent Events (GET stream or POST with sessionId).
	m.sseHandler.ServeHTTP(w, r.WithContext(telemetry.ContextWithTransport(ctx, telemetry.TransportLegacySSE)))
}

func (m *Multiplexer) serveStreamable(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	if !m.disableXAccelBuffering && !m.jsonResponse && r.Method == http.MethodPost {
		w.Header().Set("X-Accel-Buffering", "no")
	}
	m.streamableHandler.ServeHTTP(w, r.WithContext(telemetry.ContextWithTransport(ctx, telemetry.TransportStreamableHTTP)))
}

// NewHTTPServer returns an *http.Server tuned for MCP Streamable HTTP and
// legacy SSE workloads.
//
// ReadHeaderTimeout (10s) mitigates Slowloris header stalls and MaxHeaderBytes
// (1 MiB) caps header allocations, while ReadTimeout is intentionally 0 so slow
// clients and multi-megabyte inline payloads are not truncated mid-body (pair
// with netsec.MaxBodyBytes for per-endpoint body caps). WriteTimeout is
// intentionally 0 so long-lived subscriptions/listen, media generation calls,
// and legacy GET /sse streams are not severed after a fixed write deadline;
// PropagateRequestCancellation and StreamKeepAlive govern stream lifetimes.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}
