package authutil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ghchinoy/mcpkit/telemetry"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStaticBearerMiddleware_FailClosedOnNonLoopback(t *testing.T) {
	nonLoopback := []string{"", ":8080", "0.0.0.0:8080", "[::]:8080", "192.168.1.5:8080"}
	for _, addr := range nonLoopback {
		t.Run(addr, func(t *testing.T) {
			_, err := StaticBearerMiddleware(addr, "", nil)
			if !errors.Is(err, ErrInsecureNonLoopbackBind) {
				t.Errorf("StaticBearerMiddleware(%q, \"\") err = %v, want ErrInsecureNonLoopbackBind", addr, err)
			}
		})
	}

	if _, err := NewStaticBearerVerifier("   ", nil); !errors.Is(err, ErrEmptyStaticToken) {
		t.Errorf("NewStaticBearerVerifier(blank) err = %v, want ErrEmptyStaticToken", err)
	}

	// Loopback bind with empty token returns a passthrough middleware.
	mw, err := StaticBearerMiddleware("127.0.0.1:8080", "", nil)
	if err != nil {
		t.Fatalf("StaticBearerMiddleware(loopback, \"\") err = %v, want nil", err)
	}
	called := false
	rr := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rr.Code != http.StatusOK || !called {
		t.Errorf("StaticBearerMiddleware(loopback passthrough) status=%d called=%v, want 200/true", rr.Code, called)
	}
}

func TestStaticBearerMiddleware_AuthAndTelemetryIntegration(t *testing.T) {
	mw, err := StaticBearerMiddleware("0.0.0.0:8080", "super-secret-token-42", &StaticBearerOptions{
		UserID:   "operator-1",
		ClientID: "producer-cli",
		Scopes:   []string{"tools:execute"},
	})
	if err != nil {
		t.Fatalf("StaticBearerMiddleware(non-loopback, valid token) err = %v, want nil", err)
	}

	var logBuf bytes.Buffer
	logger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := sdkauth.TokenInfoFromContext(r.Context())
		if info == nil || info.UserID != "operator-1" || !TokenInfoHasScope(info, "tools:execute") {
			t.Errorf("TokenInfoFromContext = %+v, want UserID=operator-1 scope=tools:execute", info)
		}
		if TokenInfoHasScope(info, "admin:access") {
			t.Errorf("TokenInfoHasScope(admin:access) = true, want false")
		}

		// Verify MCPTelemetryMiddleware picks up sub and client_id from static bearer TokenInfo.
		tMW := telemetry.MCPTelemetryMiddleware(logger)
		handler := tMW(func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
			return &mcp.CallToolResult{}, nil
		})
		_, _ = handler(r.Context(), "tools/call", &mcp.CallToolRequest{
			Params: &mcp.CallToolParamsRaw{Name: "generate_track"},
		})
		w.WriteHeader(http.StatusOK)
	})
	secured := mw(inner)

	// 1. Missing token -> 401 with WWW-Authenticate: Bearer.
	rr := httptest.NewRecorder()
	secured.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("StaticBearerMiddleware(missing) status = %d, want 401", rr.Code)
	}
	if hdr := rr.Header().Get("WWW-Authenticate"); !strings.HasPrefix(hdr, "Bearer") {
		t.Errorf("StaticBearerMiddleware(missing) WWW-Authenticate = %q, want Bearer prefix", hdr)
	}

	// 2. Wrong token -> 401.
	badReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	rr = httptest.NewRecorder()
	secured.ServeHTTP(rr, badReq)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("StaticBearerMiddleware(wrong token) status = %d, want 401", rr.Code)
	}

	// 3. Matching token -> 200 and telemetry logs sub + client_id.
	goodReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	goodReq.Header.Set("Authorization", "Bearer super-secret-token-42")
	rr = httptest.NewRecorder()
	secured.ServeHTTP(rr, goodReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("StaticBearerMiddleware(valid token) status = %d, want 200", rr.Code)
	}

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &rec); err != nil {
		t.Fatalf("telemetry JSON unmarshal err = %v; raw=%q", err, logBuf.String())
	}
	if rec["sub"] != "operator-1" || rec["client_id"] != "producer-cli" {
		t.Errorf("telemetry record = %+v, want sub=operator-1 client_id=producer-cli", rec)
	}
}
