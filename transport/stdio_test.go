package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRunStdio_NilServer(t *testing.T) {
	if err := RunStdio(t.Context(), nil, nil); !errors.Is(err, ErrNilServer) {
		t.Errorf("RunStdio(nil server) err = %v, want ErrNilServer", err)
	}
}

func TestRunStdio_TelemetryAndCleanShutdown(t *testing.T) {
	var logBuf bytes.Buffer
	logger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)

	srv := mcp.NewServer(&mcp.Implementation{Name: "stdio-test", Version: "1.0.0"}, &mcp.ServerOptions{
		Logger: telemetry.StatelessServerLogger(logger),
	})
	srv.AddReceivingMiddleware(
		telemetry.MCPTelemetryMiddleware(logger),
		telemetry.RecoveryMiddleware(logger),
	)

	type echoIn struct {
		Text string `json:"text"`
	}
	type echoOut struct {
		Transport string `json:"transport"`
	}

	var observedTransport string
	mcp.AddTool(srv, &mcp.Tool{Name: "check_transport", Description: "Reports active transport"},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ echoIn) (*mcp.CallToolResult, echoOut, error) {
			observedTransport = telemetry.TransportFromContext(ctx)
			telemetry.AddAttrs(ctx, slog.String("mode", "local"))
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: observedTransport}},
			}, echoOut{Transport: observedTransport}, nil
		},
	)

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- RunStdio(runCtx, srv, &StdioOptions{
			Logger:    logger,
			Transport: serverTransport,
		})
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "cli-host", Version: "2.0.0"}, nil)
	session, err := client.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect(in-memory) err = %v, want nil", err)
	}

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "check_transport",
		Arguments: map[string]any{"text": "hi"},
	})
	if err != nil || res.IsError {
		t.Fatalf("session.CallTool(check_transport) err=%v isError=%v, want success", err, res.IsError)
	}
	if observedTransport != telemetry.TransportStdio {
		t.Errorf("handler observed transport = %q, want %q", observedTransport, telemetry.TransportStdio)
	}

	// Closing the client cleanly triggers EOF on server side; RunStdio must return nil.
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close() err = %v, want nil", err)
	}
	if err := <-errCh; err != nil {
		t.Errorf("RunStdio(EOF shutdown) err = %v, want nil", err)
	}

	found := false
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["event"] == "mcp_request_completed" && rec["tool"] == "check_transport" {
			found = true
			if rec["transport"] != telemetry.TransportStdio {
				t.Errorf("RunStdio telemetry transport = %v, want %q", rec["transport"], telemetry.TransportStdio)
			}
			if rec["mode"] != "local" {
				t.Errorf("RunStdio telemetry domain attr mode = %v, want %q", rec["mode"], "local")
			}
		}
	}
	if !found {
		t.Errorf("RunStdio missing mcp_request_completed log for check_transport:\n%s", logBuf.String())
	}
}
