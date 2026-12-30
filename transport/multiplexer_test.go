package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNewHTTPServer_ZeroWriteTimeout(t *testing.T) {
	srv := NewHTTPServer(":0", http.NewServeMux())
	if srv.WriteTimeout != 0 {
		t.Errorf("NewHTTPServer WriteTimeout = %v, want 0", srv.WriteTimeout)
	}
	if srv.ReadTimeout != 0 {
		t.Errorf("NewHTTPServer ReadTimeout = %v, want 0", srv.ReadTimeout)
	}
	if srv.ReadHeaderTimeout == 0 {
		t.Error("NewHTTPServer ReadHeaderTimeout = 0, want positive timeout")
	}
	if srv.MaxHeaderBytes != DefaultMaxHeaderBytes {
		t.Errorf("NewHTTPServer MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, DefaultMaxHeaderBytes)
	}
}

func TestMultiplexer_StreamableHTTPAndTelemetry(t *testing.T) {
	var logBuf bytes.Buffer
	logger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)

	srv := mcp.NewServer(&mcp.Implementation{Name: "test-mcp", Version: "1.0.0"}, &mcp.ServerOptions{
		Logger: telemetry.StatelessServerLogger(logger),
	})
	srv.AddReceivingMiddleware(telemetry.MCPTelemetryMiddleware(logger))

	type pingArgs struct {
		Message string `json:"message"`
	}
	type pingOut struct {
		Echo string `json:"echo"`
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "echo", Description: "Echo tool"},
		func(_ context.Context, _ *mcp.CallToolRequest, args pingArgs) (*mcp.CallToolResult, pingOut, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: args.Message}},
			}, pingOut{Echo: args.Message}, nil
		},
	)

	mux := NewMultiplexer(
		func(*http.Request) *mcp.Server { return srv },
		&MultiplexerOptions{Logger: logger, TrustedProxyHops: 1},
	)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: ts.URL,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect(%q) failed: %v", ts.URL, err)
	}
	defer session.Close()

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "echo",
		Arguments: map[string]any{"message": "hello"},
	})
	if err != nil {
		t.Fatalf("session.CallTool(echo) failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("session.CallTool(echo) returned IsError=true")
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
		if rec["event"] == "mcp_request_completed" && rec["tool"] == "echo" {
			found = true
			if rec["transport"] != telemetry.TransportStreamableHTTP {
				t.Errorf("Multiplexer logged transport = %v, want %q", rec["transport"], telemetry.TransportStreamableHTTP)
			}
			if rec["client_name"] != "test-client" || rec["client_version"] != "1.0.0" {
				t.Errorf("Multiplexer logged client = (%v, %v), want (test-client, 1.0.0)", rec["client_name"], rec["client_version"])
			}
			if _, ok := rec["duration_us"]; !ok {
				t.Errorf("Multiplexer logged event missing duration_us: %v", rec)
			}
		}
		if msg, _ := rec["message"].(string); strings.Contains(msg, "server session") {
			t.Errorf("Multiplexer with StatelessServerLogger emitted noisy session chatter: %v", rec)
		}
	}
	if !found {
		t.Errorf("Multiplexer missing mcp_request_completed event for echo:\n%s", logBuf.String())
	}
}

func TestMultiplexer_ForceSSEOnlyOnGET(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "test-mcp", Version: "1.0.0"}, nil)
	mux := NewMultiplexer(func(*http.Request) *mcp.Server { return srv }, nil)

	// POST with X-Mcp-Force-Sse: true must NOT route to legacy SSEHandler (which
	// requires ?sessionid=... and fails with 400 "sessionid required").
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("X-Mcp-Force-Sse", "true")

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("Multiplexer POST with X-Mcp-Force-Sse status = %d, want 200 (body: %s)", rr.Code, rr.Body.String())
	}
}
