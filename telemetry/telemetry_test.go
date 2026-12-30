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

func TestStatelessServerLogger_DropsInfoKeepsWarn(t *testing.T) {
	var buf bytes.Buffer
	base := NewCloudLoggingLogger(&buf, slog.LevelInfo)
	srvLogger := StatelessServerLogger(base)

	srvLogger.Info("server session connected")
	if buf.Len() != 0 {
		t.Errorf("StatelessServerLogger logged INFO record: %s", buf.String())
	}

	srvLogger.With("component", "sdk").Warn("unexpected transport error")
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("StatelessServerLogger WARN JSON unmarshal failed: %v", err)
	}
	if rec["severity"] != "WARNING" || rec["component"] != "sdk" {
		t.Errorf("StatelessServerLogger WARN record = %v, want severity=WARNING component=sdk", rec)
	}
}

func TestUserAgentProduct(t *testing.T) {
	tests := []struct {
		ua   string
		want string
	}{
		{"curl/8.7.1", "curl"},
		{"opencode/2.5.1 (darwin; arm64)", "opencode"},
		{"Go-http-client/1.1", "Go-http-client"},
		{"", ""},
		{"  custom-agent\r\n/1.0", "custom-agent"},
	}
	for _, tc := range tests {
		if got := UserAgentProduct(tc.ua); got != tc.want {
			t.Errorf("UserAgentProduct(%q) = %q, want %q", tc.ua, got, tc.want)
		}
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

func TestNormalizeSpanID(t *testing.T) {
	tests := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"00F067AA0BA902B7", "00f067aa0ba902b7", true},
		{"0000000000000001", "0000000000000001", true},
		{"0000000000000000", "", false},
		{"short", "", false},
		{"zzzzzzzzzzzzzzzz", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeSpanID(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("NormalizeSpanID(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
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
	if rec["logging.googleapis.com/spanId"] != "000000000000002a" {
		t.Errorf("RequestLogger spanId = %v, want %q", rec["logging.googleapis.com/spanId"], "000000000000002a")
	}
	if rec["logging.googleapis.com/trace_sampled"] != true {
		t.Errorf("RequestLogger trace_sampled = %v, want true", rec["logging.googleapis.com/trace_sampled"])
	}
	if rec["remoteIP"] != "203.0.113.77" {
		t.Errorf("RequestLogger remoteIP = %v, want %q", rec["remoteIP"], "203.0.113.77")
	}

	buf.Reset()
	factory := NewRequestLoggerFunc(
		WithBaseLogger(base),
		WithTrustedProxyHops(1),
		WithTraceProjectID("demo-proj"),
	)
	factory(req).Info("via-factory")
	var rec2 map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec2); err != nil {
		t.Fatalf("NewRequestLoggerFunc JSON unmarshal failed: %v", err)
	}
	if rec2["logging.googleapis.com/trace"] != wantTrace ||
		rec2["logging.googleapis.com/spanId"] != "000000000000002a" ||
		rec2["logging.googleapis.com/trace_sampled"] != true ||
		rec2["remoteIP"] != "203.0.113.77" {
		t.Errorf("NewRequestLoggerFunc record = %v, want trace=%q spanId=000000000000002a trace_sampled=true remoteIP=203.0.113.77", rec2, wantTrace)
	}
}

func TestRequestLogger_SpanIDAndTraceparent(t *testing.T) {
	tests := []struct {
		name             string
		cloudTraceHeader string
		traceparent      string
		projectID        string
		wantTraceKey     string
		wantTraceVal     string
		wantSpanKey      string
		wantSpanVal      string
		wantSampledKey   string
		wantSampled      *bool
	}{
		{
			name:             "cloud_trace_max_uint64_unsampled",
			cloudTraceHeader: "0123456789abcdef0123456789abcdef/18446744073709551615;o=0",
			projectID:        "demo-proj",
			wantTraceKey:     "logging.googleapis.com/trace",
			wantTraceVal:     "projects/demo-proj/traces/0123456789abcdef0123456789abcdef",
			wantSpanKey:      "logging.googleapis.com/spanId",
			wantSpanVal:      "ffffffffffffffff",
			wantSampledKey:   "logging.googleapis.com/trace_sampled",
			wantSampled:      boolPtr(false),
		},
		{
			name:             "cloud_trace_zero_span_omits_spanId",
			cloudTraceHeader: "0123456789abcdef0123456789abcdef/0;o=1",
			projectID:        "demo-proj",
			wantTraceKey:     "logging.googleapis.com/trace",
			wantTraceVal:     "projects/demo-proj/traces/0123456789abcdef0123456789abcdef",
			wantSpanKey:      "logging.googleapis.com/spanId",
			wantSampledKey:   "logging.googleapis.com/trace_sampled",
			wantSampled:      boolPtr(true),
		},
		{
			name:             "cloud_trace_malformed_span_keeps_trace",
			cloudTraceHeader: "0123456789abcdef0123456789abcdef/notanumber",
			projectID:        "demo-proj",
			wantTraceKey:     "logging.googleapis.com/trace",
			wantTraceVal:     "projects/demo-proj/traces/0123456789abcdef0123456789abcdef",
			wantSpanKey:      "logging.googleapis.com/spanId",
			wantSampledKey:   "logging.googleapis.com/trace_sampled",
		},
		{
			name:           "w3c_traceparent_gcp_sampled",
			traceparent:    "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01",
			projectID:      "demo-proj",
			wantTraceKey:   "logging.googleapis.com/trace",
			wantTraceVal:   "projects/demo-proj/traces/4bf92f3577b34da6a3ce929d0e0e4736",
			wantSpanKey:    "logging.googleapis.com/spanId",
			wantSpanVal:    "00f067aa0ba902b7",
			wantSampledKey: "logging.googleapis.com/trace_sampled",
			wantSampled:    boolPtr(true),
		},
		{
			name:           "w3c_traceparent_local_dev_unsampled",
			traceparent:    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
			projectID:      "",
			wantTraceKey:   "traceId",
			wantTraceVal:   "4bf92f3577b34da6a3ce929d0e0e4736",
			wantSpanKey:    "spanId",
			wantSpanVal:    "00f067aa0ba902b7",
			wantSampledKey: "traceSampled",
			wantSampled:    boolPtr(false),
		},
		{
			name:             "cloud_trace_precedence_over_traceparent",
			cloudTraceHeader: "11111111111111111111111111111111/255;o=1",
			traceparent:      "00-22222222222222222222222222222222-3333333333333333-00",
			projectID:        "demo-proj",
			wantTraceKey:     "logging.googleapis.com/trace",
			wantTraceVal:     "projects/demo-proj/traces/11111111111111111111111111111111",
			wantSpanKey:      "logging.googleapis.com/spanId",
			wantSpanVal:      "00000000000000ff",
			wantSampledKey:   "logging.googleapis.com/trace_sampled",
			wantSampled:      boolPtr(true),
		},
		{
			name:           "invalid_traceparent_version_ff_ignored",
			traceparent:    "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
			projectID:      "demo-proj",
			wantTraceKey:   "logging.googleapis.com/trace",
			wantSpanKey:    "logging.googleapis.com/spanId",
			wantSampledKey: "logging.googleapis.com/trace_sampled",
		},
		{
			name:           "invalid_traceparent_zero_span_ignored",
			traceparent:    "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
			projectID:      "demo-proj",
			wantTraceKey:   "logging.googleapis.com/trace",
			wantSpanKey:    "logging.googleapis.com/spanId",
			wantSampledKey: "logging.googleapis.com/trace_sampled",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			base := NewCloudLoggingLogger(&buf, slog.LevelInfo)
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			if tc.cloudTraceHeader != "" {
				req.Header.Set("X-Cloud-Trace-Context", tc.cloudTraceHeader)
			}
			if tc.traceparent != "" {
				req.Header.Set("traceparent", tc.traceparent)
			}

			RequestLogger(req, WithBaseLogger(base), WithTraceProjectID(tc.projectID)).Info("handled")

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
				t.Fatalf("RequestLogger(%q, %q) JSON unmarshal failed: %v", tc.cloudTraceHeader, tc.traceparent, err)
			}
			if tc.wantTraceVal == "" {
				if _, exists := rec[tc.wantTraceKey]; exists {
					t.Errorf("RequestLogger(%q, %q) emitted %q=%v, want omitted", tc.cloudTraceHeader, tc.traceparent, tc.wantTraceKey, rec[tc.wantTraceKey])
				}
			} else if rec[tc.wantTraceKey] != tc.wantTraceVal {
				t.Errorf("RequestLogger(%q, %q)[%q] = %v, want %q", tc.cloudTraceHeader, tc.traceparent, tc.wantTraceKey, rec[tc.wantTraceKey], tc.wantTraceVal)
			}
			if tc.wantSpanVal == "" {
				if _, exists := rec[tc.wantSpanKey]; exists {
					t.Errorf("RequestLogger(%q, %q) emitted %q=%v, want omitted", tc.cloudTraceHeader, tc.traceparent, tc.wantSpanKey, rec[tc.wantSpanKey])
				}
			} else if rec[tc.wantSpanKey] != tc.wantSpanVal {
				t.Errorf("RequestLogger(%q, %q)[%q] = %v, want %q", tc.cloudTraceHeader, tc.traceparent, tc.wantSpanKey, rec[tc.wantSpanKey], tc.wantSpanVal)
			}
			if tc.wantSampled == nil {
				if _, exists := rec[tc.wantSampledKey]; exists {
					t.Errorf("RequestLogger(%q, %q) emitted %q=%v, want omitted", tc.cloudTraceHeader, tc.traceparent, tc.wantSampledKey, rec[tc.wantSampledKey])
				}
			} else if rec[tc.wantSampledKey] != *tc.wantSampled {
				t.Errorf("RequestLogger(%q, %q)[%q] = %v, want %v", tc.cloudTraceHeader, tc.traceparent, tc.wantSampledKey, rec[tc.wantSampledKey], *tc.wantSampled)
			}
		})
	}
}

func boolPtr(v bool) *bool { return &v }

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
	ctx = ContextWithClientFallback(ctx, "curl")

	// 1. MCP 2026-07-28 _meta clientInfo takes precedence over User-Agent fallback.
	req := &mcp.CallToolRequest{
		Params: &mcp.CallToolParamsRaw{
			Meta: mcp.Meta{
				clientInfoMetaKey: map[string]any{
					"name":    "opencode",
					"version": "2.5.1",
				},
			},
			Name: "dictionary_lookup",
		},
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
	if rec["client_name"] != "opencode" || rec["client_version"] != "2.5.1" {
		t.Errorf("MCPTelemetryMiddleware clientInfo = (%v, %v), want (opencode, 2.5.1)", rec["client_name"], rec["client_version"])
	}
	if _, ok := rec["duration_us"]; !ok {
		t.Errorf("MCPTelemetryMiddleware missing duration_us field: %v", rec)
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

	// 2. When clientInfo is absent, User-Agent fallback populates client_name.
	buf.Reset()
	bareReq := &mcp.CallToolRequest{
		Params: &mcp.CallToolParamsRaw{Name: "dictionary_lookup"},
	}
	if _, err := handler(ctx, "tools/call", bareReq); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(fallback) returned error: %v", err)
	}
	var fbRec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &fbRec); err != nil {
		t.Fatalf("MCPTelemetryMiddleware fallback unmarshal failed: %v", err)
	}
	if fbRec["client_name"] != "curl" {
		t.Errorf("MCPTelemetryMiddleware fallback client_name = %v, want %q", fbRec["client_name"], "curl")
	}
	if _, hasVer := fbRec["client_version"]; hasVer {
		t.Errorf("MCPTelemetryMiddleware fallback should not emit client_version: %v", fbRec["client_version"])
	}

	// 3. IsError tool results elevate severity to WARNING.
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

	// 4. Typed-nil params (omitted JSON-RPC "params") must not panic.
	buf.Reset()
	typedNilReq := &mcp.ServerRequest[*mcp.ListToolsParams]{Params: nil}
	if _, err := handler(ctx, "tools/list", typedNilReq); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(typed-nil ListToolsParams) returned error: %v", err)
	}
	var nilRec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &nilRec); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(typed-nil) log unmarshal failed: %v", err)
	}
	if nilRec["method"] != "tools/list" || nilRec["client_name"] != "curl" || nilRec["ok"] != true {
		t.Errorf("MCPTelemetryMiddleware(typed-nil) record = %v, want method=tools/list client_name=curl ok=true", nilRec)
	}

	_ = sdkauth.TokenInfoFromContext(ctx)
}
