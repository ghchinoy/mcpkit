package transport

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ErrNilServer is returned by RunStdio when server is nil.
var ErrNilServer = errors.New("transport: server must not be nil")

// StdioOptions configures RunStdio.
type StdioOptions struct {
	// Logger attaches a session-scoped slog.Logger to the stdio context.
	// When nil, RunStdio defaults to telemetry.NewStderrLogger() so diagnostic
	// logs never write to stdout and corrupt JSON-RPC framing.
	Logger *slog.Logger

	// Transport overrides the default &mcp.StdioTransport{} (for example,
	// mcp.NewInMemoryTransports() in unit tests).
	Transport mcp.Transport
}

// RunStdio runs server over stdio with telemetry.TransportStdio and a
// stderr-safe logger attached to ctx so MCPTelemetryMiddleware and handlers
// reading telemetry.TransportFromContext(ctx) observe transport="stdio".
//
// Graceful client disconnect (io.EOF) and context cancellation
// (context.Canceled) return nil.
func RunStdio(ctx context.Context, server *mcp.Server, opts *StdioOptions) error {
	if server == nil {
		return ErrNilServer
	}
	var cfg StdioOptions
	if opts != nil {
		cfg = *opts
	}
	logger := cfg.Logger
	if logger == nil {
		logger = telemetry.NewStderrLogger()
	}
	tr := cfg.Transport
	if tr == nil {
		tr = &mcp.StdioTransport{}
	}

	ctx = telemetry.ContextWithLogger(ctx, logger)
	ctx = telemetry.ContextWithTransport(ctx, telemetry.TransportStdio)

	err := server.Run(ctx, tr)
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
