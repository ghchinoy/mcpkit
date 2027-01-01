package telemetry

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

type bearerStringer struct {
	text string
}

func (s bearerStringer) String() string { return s.text }

type secretLogValuer struct {
	calls int
	val   string
}

func (v *secretLogValuer) LogValue() slog.Value {
	v.calls++
	return slog.StringValue(v.val)
}

func TestRedactingHandler_FastPathsAndEdgeCases(t *testing.T) {
	longCustomKey := strings.Repeat("CustomPrefix", 6) + "SecretKey" // > 64 bytes
	nonASCIIKey := "cl\u00e9_secr\u00e8te"

	tests := []struct {
		name      string
		key       string
		val       string
		wantClean bool
	}{
		{name: "github_ghp_after_benign_gh", key: "info", val: "github.com/ghchinoy token ghp_0123456789abcdefghijkl", wantClean: true},
		{name: "github_gho", key: "info", val: "gho_0123456789abcdefghijkl", wantClean: true},
		{name: "github_ghu", key: "info", val: "ghu_0123456789abcdefghijkl", wantClean: true},
		{name: "github_ghs", key: "info", val: "ghs_0123456789abcdefghijkl", wantClean: true},
		{name: "github_ghr", key: "info", val: "ghr_0123456789abcdefghijkl", wantClean: true},
		{name: "benign_gh_substrings", key: "path", val: "github.com/ghchinoy/mcpkit high throughput right", wantClean: false},
		{name: "mixed_case_bearer", key: "hdr", val: "bEaReR eyJhbGciOiJIUzI1NiJ9.payload.sig", wantClean: true},
		{name: "camelCase_sensitive_key", key: "Authorization", val: "raw-value", wantClean: true},
		{name: "camelCase_sensitive_suffix", key: "Gemini_API_Key", val: "raw-value", wantClean: true},
		{name: "long_custom_sensitive_key", key: longCustomKey, val: "raw-value", wantClean: true},
		{name: "non_ascii_sensitive_key", key: "CL\u00c9_SECR\u00c8TE", val: "raw-value", wantClean: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			base := NewCloudLoggingLogger(&buf, slog.LevelInfo)
			logger := slog.New(NewRedactingHandler(
				base.Handler(),
				WithSensitiveKeys(longCustomKey, nonASCIIKey),
			))
			logger.Info("check", tc.key, tc.val)

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
				t.Fatalf("json.Unmarshal(%q) err = %v", buf.String(), err)
			}
			got, _ := rec[tc.key].(string)
			if tc.wantClean {
				if !strings.Contains(got, RedactedValue) || strings.Contains(got, "0123456789abcdefghijkl") || strings.Contains(got, "eyJhbGciOiJIUzI1NiJ9") || got == "raw-value" {
					t.Errorf("RedactingHandler(%q, %q) = %q, want redacted", tc.key, tc.val, got)
				}
			} else if got != tc.val {
				t.Errorf("RedactingHandler(%q, %q) = %q, want unchanged %q", tc.key, tc.val, got, tc.val)
			}
		})
	}

	// LogValuer must be resolved once and redacted without re-evaluation by next.
	var lvBuf bytes.Buffer
	lvBase := NewCloudLoggingLogger(&lvBuf, slog.LevelInfo)
	lvLogger := slog.New(NewRedactingHandler(lvBase.Handler()))
	lv := &secretLogValuer{val: "Bearer super-secret-valuer-token"}
	lvLogger.Info("valuer test", "detail", lv)
	if lv.calls != 1 {
		t.Errorf("secretLogValuer.LogValue() calls = %d, want 1", lv.calls)
	}
	if strings.Contains(lvBuf.String(), "super-secret-valuer-token") || !strings.Contains(lvBuf.String(), RedactedValue) {
		t.Errorf("RedactingHandler(LogValuer) output = %q, want redacted", lvBuf.String())
	}

	// Benign nested group preserves values without altering structure.
	var grpBuf bytes.Buffer
	grpBase := NewCloudLoggingLogger(&grpBuf, slog.LevelInfo)
	grpLogger := slog.New(NewRedactingHandler(grpBase.Handler()))
	grpLogger.Info("benign group", "meta", slog.GroupValue(
		slog.String("repo", "github.com/ghchinoy/mcpkit"),
		slog.Int("count", 42),
	))
	var grpRec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(grpBuf.Bytes()), &grpRec); err != nil {
		t.Fatalf("benign group unmarshal err = %v", err)
	}
	meta, _ := grpRec["meta"].(map[string]any)
	if meta == nil || meta["repo"] != "github.com/ghchinoy/mcpkit" || meta["count"] != float64(42) {
		t.Errorf("benign group meta = %+v, want unchanged repo and count", meta)
	}
}

func TestRedactingHandler_SensitiveWithGroupAndKindAny(t *testing.T) {
	var buf bytes.Buffer
	base := NewCloudLoggingLogger(&buf, slog.LevelInfo).Handler()
	redacted := NewRedactingHandler(base, WithRedactedLiterals("top-secret-literal-99"))
	logger := slog.New(redacted)

	// 1. Sensitive WithGroup name redacts all child attrs (including nested WithGroup/WithAttrs).
	credLogger := logger.WithGroup("user_credentials").With("raw", "never-leak").WithGroup("nested")
	credLogger.Info("group check", "value", "also-secret")

	// 2. Non-error KindAny values: http.Header, map[string]string, map[string]any, []string, fmt.Stringer.
	hdr := http.Header{
		"Authorization": []string{"Bearer eyJhbGciOiJIUzI1NiJ9.secret"},
		"X-Trace":       []string{"ok", "token=ghp_123456789012345678901234567890"},
	}
	logger.Info("any check",
		"headers", hdr,
		"str_map", map[string]string{"password": "pw", "note": "Bearer secret12345"},
		"any_map", map[string]any{
			"api_key": "raw-key",
			"nested":  map[string]any{"msg": "contains top-secret-literal-99"},
		},
		"tags", []string{"benign", "sk-abcdefghijklmnopqrstuvwxyz012345"},
		"stringer", bearerStringer{text: "auth Bearer mytoken12345"},
	)

	out := buf.String()
	leaks := []string{
		"never-leak",
		"also-secret",
		"eyJhbGciOiJIUzI1NiJ9.secret",
		"ghp_123456789012345678901234567890",
		`"pw"`,
		"secret12345",
		"raw-key",
		"top-secret-literal-99",
		"sk-abcdefghijklmnopqrstuvwxyz012345",
		"mytoken12345",
	}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("NewRedactingHandler leaked %q in output:\n%s", leak, out)
		}
	}
	// Original http.Header must not be mutated in place.
	if hdr.Get("Authorization") != "Bearer eyJhbGciOiJIUzI1NiJ9.secret" {
		t.Errorf("NewRedactingHandler mutated caller http.Header in place: %v", hdr)
	}
}

func BenchmarkRedactingHandler(b *testing.B) {
	baseJSON := NewCloudLoggingLogger(io.Discard, slog.LevelInfo).Handler()
	redacted := NewRedactingHandler(baseJSON)
	baseLogger := slog.New(baseJSON)
	redactedLogger := slog.New(redacted)

	b.Run("MCPRequestCompleted/Baseline", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			baseLogger.Info("mcp request completed",
				"event", "mcp_request_completed",
				"method", "tools/call",
				"tool", "dictionary_lookup",
				"transport", "streamable-http",
				"remoteIP", "203.0.113.10",
				"duration_us", 1420,
				"ok", true,
			)
		}
	})

	b.Run("MCPRequestCompleted/RedactingHandler", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			redactedLogger.Info("mcp request completed",
				"event", "mcp_request_completed",
				"method", "tools/call",
				"tool", "dictionary_lookup",
				"transport", "streamable-http",
				"remoteIP", "203.0.113.10",
				"duration_us", 1420,
				"ok", true,
			)
		}
	})

	b.Run("NestedGroup/RedactingHandler", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			redactedLogger.Info("mcp request completed",
				"meta", slog.GroupValue(
					slog.String("remoteIP", "203.0.113.10"),
					slog.String("repo", "github.com/ghchinoy/mcpkit"),
					slog.Int("status", 200),
				),
			)
		}
	})

	payloadWithGH := strings.Repeat("github.com/ghchinoy/mcpkit high throughput right ", 84) // ~4 KB
	b.Run("PayloadScaling/Baseline04KB", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			baseLogger.Info("payload", "body", payloadWithGH)
		}
	})
	b.Run("PayloadScaling/RedactedWithGH04KB", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			redactedLogger.Info("payload", "body", payloadWithGH)
		}
	})
}
