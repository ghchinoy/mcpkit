package netsec

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrivateNoStoreMiddleware(t *testing.T) {
	downstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Simulate go-sdk StreamableHTTPHandler setting its own Cache-Control.
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: message\n\n"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("ResponseController.Flush() err = %v, want nil", err)
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})

	mw := PrivateNoStoreMiddleware("X-GitHub-Token", "Authorization")
	handler := mw(downstream)

	// 1. Request with credential header overwrites Cache-Control to private, no-store.
	reqCred := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqCred.Header.Set("x-github-token", "ghp_exampletoken")
	rrCred := httptest.NewRecorder()
	handler.ServeHTTP(rrCred, reqCred)
	if got := rrCred.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("PrivateNoStoreMiddleware(with X-GitHub-Token) Cache-Control = %q, want %q", got, "private, no-store")
	}
	if !rrCred.Flushed {
		t.Error("PrivateNoStoreMiddleware(with X-GitHub-Token) Flushed = false, want true")
	}

	// 2. Request without credential header leaves downstream Cache-Control untouched.
	reqPublic := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rrPublic := httptest.NewRecorder()
	handler.ServeHTTP(rrPublic, reqPublic)
	if got := rrPublic.Header().Get("Cache-Control"); got != "no-cache, no-transform" {
		t.Errorf("PrivateNoStoreMiddleware(without credential) Cache-Control = %q, want %q", got, "no-cache, no-transform")
	}

	// 3. Default header list (no args) matches Authorization.
	defaultHandler := PrivateNoStoreMiddleware()(downstream)
	reqAuth := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqAuth.Header.Set("Authorization", "Bearer tok")
	rrAuth := httptest.NewRecorder()
	defaultHandler.ServeHTTP(rrAuth, reqAuth)
	if got := rrAuth.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("PrivateNoStoreMiddleware(default, Authorization) Cache-Control = %q, want %q", got, "private, no-store")
	}
}
