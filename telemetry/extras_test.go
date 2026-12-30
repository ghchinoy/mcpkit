package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNewStderrLogger_WritesJSONToStderrOnly(t *testing.T) {
	t.Setenv("K_SERVICE", "lyria-mcp")
	t.Setenv("LOG_FORMAT", "json")

	var stdoutBuf, stderrBuf bytes.Buffer
	logger := newLoggerForWriters(&stderrBuf, &stderrBuf)
	logger.Info("stdio diagnostic", "event", "startup")

	if stdoutBuf.Len() != 0 {
		t.Errorf("newLoggerForWriters wrote %d bytes to stdout, want 0", stdoutBuf.Len())
	}
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stderrBuf.Bytes()), &rec); err != nil {
		t.Fatalf("stderr JSON unmarshal err = %v; raw=%q", err, stderrBuf.String())
	}
	if rec["severity"] != "INFO" || rec["message"] != "stdio diagnostic" {
		t.Errorf("stderr record = %+v, want severity=INFO message=%q", rec, "stdio diagnostic")
	}

	// Ensure exported constructor returns a valid non-nil logger.
	if got := NewStderrLogger(); got == nil {
		t.Error("NewStderrLogger returned nil, want non-nil *slog.Logger")
	}
}

func TestAddAttrs_ConcurrentAndReservedKeys(t *testing.T) {
	// Calling AddAttrs outside MCPTelemetryMiddleware must be a safe no-op.
	AddAttrs(t.Context(), slog.String("model", "lyria-3"))
	AddAttrs(nil, slog.String("model", "lyria-3")) //nolint:staticcheck // explicitly testing nil context safety

	var buf bytes.Buffer
	logger := NewCloudLoggingLogger(&buf, slog.LevelInfo)
	mw := MCPTelemetryMiddleware(logger)

	handler := mw(func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				AddAttrs(ctx,
					slog.String(fmt.Sprintf("worker_%d", idx), "ok"),
					slog.String("event", "spoofed"),
					slog.String("ok", "spoofed"),
					slog.String("logging.googleapis.com/trace", "spoofed"),
				)
			}(i)
		}
		wg.Wait()
		AddAttrs(ctx,
			slog.String("model", "lyria-3-pro"),
			slog.Int("audio_bytes", 16384),
			slog.Float64("estimated_cost_usd", 0.04),
		)
		return &mcp.CallToolResult{}, nil
	})

	ctx := ContextWithTransport(ContextWithLogger(t.Context(), logger), TransportStdio)
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "generate_music"}}
	if _, err := handler(ctx, "tools/call", req); err != nil {
		t.Fatalf("MCPTelemetryMiddleware(AddAttrs) err = %v, want nil", err)
	}

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("AddAttrs log JSON unmarshal err = %v; raw=%q", err, buf.String())
	}
	if rec["event"] != "mcp_request_completed" {
		t.Errorf("AddAttrs allowed reserved event override: got %v, want %q", rec["event"], "mcp_request_completed")
	}
	if rec["ok"] != true {
		t.Errorf("AddAttrs allowed reserved ok override: got %v, want true", rec["ok"])
	}
	if _, exists := rec["logging.googleapis.com/trace"]; exists {
		t.Errorf("AddAttrs allowed reserved Cloud Logging trace key override: %v", rec["logging.googleapis.com/trace"])
	}
	if rec["transport"] != TransportStdio {
		t.Errorf("record transport = %v, want %q", rec["transport"], TransportStdio)
	}
	if rec["model"] != "lyria-3-pro" || rec["audio_bytes"] != float64(16384) {
		t.Errorf("record domain attrs = (%v, %v), want (lyria-3-pro, 16384)", rec["model"], rec["audio_bytes"])
	}
}

func TestRecoveryMiddleware_ToolResourcePromptAndTelemetryOrdering(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		req        mcp.Request
		wantField  string
		wantTarget string
	}{
		{
			name:       "tool_panic",
			method:     "tools/call",
			req:        &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "boom_tool"}},
			wantField:  "tool",
			wantTarget: "boom_tool",
		},
		{
			name:       "resource_panic",
			method:     "resources/read",
			req:        &mcp.ReadResourceRequest{Params: &mcp.ReadResourceParams{URI: "lyria://models"}},
			wantField:  "resource",
			wantTarget: "lyria://models",
		},
		{
			name:       "prompt_panic",
			method:     "prompts/get",
			req:        &mcp.GetPromptRequest{Params: &mcp.GetPromptParams{Name: "compose_prompt"}},
			wantField:  "prompt",
			wantTarget: "compose_prompt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := NewCloudLoggingLogger(&buf, slog.LevelInfo)

			// Outer telemetry wraps inner recovery (canonical ordering).
			wrapped := MCPTelemetryMiddleware(logger)(RecoveryMiddleware(logger)(
				func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
					panic("secret internal database DSN postgres://user:pass@10.0.0.2/db")
				},
			))

			ctx := ContextWithTransport(ContextWithLogger(t.Context(), logger), TransportStdio)
			res, err := wrapped(ctx, tc.method, tc.req)
			if res != nil {
				t.Errorf("RecoveryMiddleware(%s) res = %+v, want nil", tc.method, res)
			}
			if !errors.Is(err, ErrHandlerPanic) {
				t.Fatalf("RecoveryMiddleware(%s) err = %v, want ErrHandlerPanic", tc.method, err)
			}
			if strings.Contains(err.Error(), "postgres://") {
				t.Errorf("RecoveryMiddleware(%s) client error leaked panic details: %q", tc.method, err.Error())
			}

			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 2 {
				t.Fatalf("RecoveryMiddleware(%s) emitted %d log lines, want 2 (panic + completion):\n%s", tc.method, len(lines), buf.String())
			}

			var panicRec, doneRec map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &panicRec); err != nil {
				t.Fatalf("unmarshal panic log err = %v", err)
			}
			if err := json.Unmarshal([]byte(lines[1]), &doneRec); err != nil {
				t.Fatalf("unmarshal completion log err = %v", err)
			}

			if panicRec["severity"] != "ERROR" || panicRec["event"] != "mcp_handler_panic" {
				t.Errorf("panic record = %+v, want severity=ERROR event=mcp_handler_panic", panicRec)
			}
			if panicRec[tc.wantField] != tc.wantTarget {
				t.Errorf("panic record[%q] = %v, want %q", tc.wantField, panicRec[tc.wantField], tc.wantTarget)
			}
			if stack, _ := panicRec["stack"].(string); !strings.Contains(stack, "TestRecoveryMiddleware") {
				t.Errorf("panic record missing stack trace: %q", stack)
			}
			if doneRec["event"] != "mcp_request_completed" || doneRec["is_error"] != true || doneRec["ok"] != false {
				t.Errorf("completion record = %+v, want mcp_request_completed is_error=true ok=false", doneRec)
			}
		})
	}

	// Normal non-panicking handler passes through untouched.
	var okBuf bytes.Buffer
	okLogger := NewCloudLoggingLogger(&okBuf, slog.LevelInfo)
	okHandler := RecoveryMiddleware(okLogger)(func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{}, nil
	})
	if res, err := okHandler(t.Context(), "tools/call", nil); err != nil || res == nil {
		t.Errorf("RecoveryMiddleware(normal) = (%v, %v), want non-nil result and nil error", res, err)
	}
}

func TestNewRedactingHandler_CloudLoggingCompositionAndScrubbing(t *testing.T) {
	const literalSecret = "my-custom-lyria-secret-9988"

	var buf bytes.Buffer
	base := NewCloudLoggingLogger(&buf, slog.LevelInfo)
	redacted := slog.New(NewRedactingHandler(
		base.Handler(),
		WithRedactedLiterals(literalSecret),
		WithSensitiveKeys("x_custom_cred"),
	))

	reqLogger := redacted.With(
		"authorization", "Bearer top-secret-jwt",
		"service", "producer",
	).WithGroup("upstream")

	wrappedErr := fmt.Errorf("upstream call failed with Bearer eyJhbGciOi.payload.sig and key AIzaSyD0123456789abcdefghijk and %s", literalSecret)
	reqLogger.Warn("request failed for "+literalSecret,
		"gemini_api_key", "AIzaSyD0123456789abcdefghijk",
		"x_custom_cred", "hidden",
		"error", wrappedErr,
		"status_code", 502,
		"ok", false,
		"nested", slog.GroupValue(
			slog.String("refresh_token", "rt_12345"),
			slog.String("region", "us-central1"),
		),
	)

	raw := buf.String()
	for _, leaked := range []string{"top-secret-jwt", "eyJhbGciOi", "AIzaSyD0123456789abcdefghijk", literalSecret, "hidden", "rt_12345"} {
		if strings.Contains(raw, leaked) {
			t.Errorf("NewRedactingHandler leaked %q in log output: %s", leaked, raw)
		}
	}

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("NewRedactingHandler JSON unmarshal err = %v; raw=%q", err, raw)
	}
	if rec["severity"] != "WARNING" {
		t.Errorf("NewRedactingHandler broke Cloud Logging severity = %v, want WARNING", rec["severity"])
	}
	if msg, _ := rec["message"].(string); !strings.Contains(msg, RedactedValue) {
		t.Errorf("NewRedactingHandler message = %q, want redacted placeholder", msg)
	}
	if rec["service"] != "producer" {
		t.Errorf("NewRedactingHandler mutated benign attr service = %v, want producer", rec["service"])
	}
	if rec["authorization"] != RedactedValue {
		t.Errorf("NewRedactingHandler WithAttrs authorization = %v, want %q", rec["authorization"], RedactedValue)
	}

	upstream, _ := rec["upstream"].(map[string]any)
	if upstream == nil {
		t.Fatalf("NewRedactingHandler missing upstream group: %+v", rec)
	}
	if upstream["status_code"] != float64(502) || upstream["ok"] != false {
		t.Errorf("NewRedactingHandler mutated benign group attrs: %+v", upstream)
	}
	if upstream["gemini_api_key"] != RedactedValue || upstream["x_custom_cred"] != RedactedValue {
		t.Errorf("NewRedactingHandler failed to redact group keys: %+v", upstream)
	}
	nested, _ := upstream["nested"].(map[string]any)
	if nested == nil || nested["refresh_token"] != RedactedValue || nested["region"] != "us-central1" {
		t.Errorf("NewRedactingHandler nested group = %+v, want refresh_token=[REDACTED] region=us-central1", nested)
	}
}
