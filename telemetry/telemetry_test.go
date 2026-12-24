package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNewCloudLoggingLogger_SeverityAndMessage(t *testing.T) {
	var buf bytes.Buffer
	logger := NewCloudLoggingLogger(&buf, slog.LevelDebug)
	logger.Warn("upstream retry", "event", "test_warn")

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("NewCloudLoggingLogger output unmarshal failed: %v", err)
	}
	if rec["severity"] != "WARNING" {
		t.Errorf("NewCloudLoggingLogger severity = %v, want %q", rec["severity"], "WARNING")
	}
	if rec["message"] != "upstream retry" {
		t.Errorf("NewCloudLoggingLogger message = %v, want %q", rec["message"], "upstream retry")
	}
	if _, exists := rec["level"]; exists {
		t.Errorf("NewCloudLoggingLogger should rename level to severity: %v", rec)
	}
}

func TestNormalizeTraceID(t *testing.T) {
	tests := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdef", true},
		{"00000000000000000000000000000000", "", false},
		{"short", "", false},
		{"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeTraceID(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("NormalizeTraceID(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestRequestLogger_TraceCorrelation(t *testing.T) {
	var buf bytes.Buffer
	base := NewCloudLoggingLogger(&buf, slog.LevelInfo)

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.77")
	req.Header.Set("X-Cloud-Trace-Context", "0123456789ABCDEF0123456789abcdef/42;o=1")

	RequestLogger(req,
		WithBaseLogger(base),
		WithTrustedProxyHops(1),
		WithTraceProjectID("demo-proj"),
	).Info("handled")

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("RequestLogger JSON unmarshal failed: %v", err)
	}
	wantTrace := "projects/demo-proj/traces/0123456789abcdef0123456789abcdef"
	if rec["logging.googleapis.com/trace"] != wantTrace {
		t.Errorf("RequestLogger trace = %v, want %q", rec["logging.googleapis.com/trace"], wantTrace)
	}
	if rec["remoteIP"] != "203.0.113.77" {
		t.Errorf("RequestLogger remoteIP = %v, want %q", rec["remoteIP"], "203.0.113.77")
	}
}

func TestMCPTelemetryMiddleware_EmitsCanonicalEvent(t *testing.T) {
	var buf bytes.Buffer
	logger := NewCloudLoggingLogger(&buf, slog.LevelInfo)

	mw := MCPTelemetryMiddleware(logger)
	handler := mw(func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "ok"}},
		}, nil
	})

	ctx := ContextWithLogger(context.Background(), logger)
	ctx = ContextWithTransport(ctx, TransportStreamableHTTP)
	ctx = ContextWithProtocolVersion(ctx, "2026-07-28")

	// Verify tool name extraction with CallToolRequest.
	req := &mcp.CallToolRequest{
		Params: &mcp.CallToolParamsRaw{Name: "dictionary_lookup"},
	}
	if _, err := handler(ctx, "tools/call", req); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(tools/call) returned error: %v", err)
	}

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("MCPTelemetryMiddleware log unmarshal failed: %v", err)
	}
	if rec["event"] != "mcp_request_completed" {
		t.Errorf("MCPTelemetryMiddleware event = %v, want %q", rec["event"], "mcp_request_completed")
	}
	if rec["tool"] != "dictionary_lookup" {
		t.Errorf("MCPTelemetryMiddleware tool = %v, want %q", rec["tool"], "dictionary_lookup")
	}
	if rec["transport"] != TransportStreamableHTTP {
		t.Errorf("MCPTelemetryMiddleware transport = %v, want %q", rec["transport"], TransportStreamableHTTP)
	}
	if rec["protocol_version"] != "2026-07-28" {
		t.Errorf("MCPTelemetryMiddleware protocol_version = %v, want %q", rec["protocol_version"], "2026-07-28")
	}
	if rec["ok"] != true {
		t.Errorf("MCPTelemetryMiddleware ok = %v, want true", rec["ok"])
	}

	// Verify IsError tool results elevate severity to WARNING.
	buf.Reset()
	errHandler := mw(func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{IsError: true}, nil
	})
	if _, err := errHandler(ctx, "tools/call", req); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(IsError) returned error: %v", err)
	}
	if !strings.Contains(buf.String(), `"severity":"WARNING"`) {
		t.Errorf("MCPTelemetryMiddleware(IsError) log = %s, want WARNING severity", buf.String())
	}

	// Confirm sdkauth.TokenInfo integration compiles cleanly against go-sdk/auth.
	_ = sdkauth.TokenInfoFromContext(ctx)
}
