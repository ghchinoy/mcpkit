package netsec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsLoopbackBind(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{addr: "127.0.0.1:8080", want: true},
		{addr: "127.0.0.42:0", want: true},
		{addr: "[::1]:8080", want: true},
		{addr: "localhost:8080", want: true},
		{addr: "LOCALHOST:3000", want: true},
		{addr: "127.0.0.1", want: true},
		{addr: "::1", want: true},
		{addr: "[::1]", want: true},
		{addr: "localhost", want: true},
		{addr: "[::ffff:127.0.0.1]:8080", want: true},
		{addr: "", want: false},
		{addr: ":8080", want: false},
		{addr: "0.0.0.0:8080", want: false},
		{addr: "[::]:8080", want: false},
		{addr: "::", want: false},
		{addr: "192.168.1.10:8080", want: false},
		{addr: "10.0.0.1:8080", want: false},
		{addr: "mcp.example.com:443", want: false},
		{addr: "localhost:", want: false},
		{addr: "not:a:valid:addr", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			if got := IsLoopbackBind(tc.addr); got != tc.want {
				t.Errorf("IsLoopbackBind(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestNewOriginPolicy_Validation(t *testing.T) {
	invalid := []string{
		"*",
		"https://*",
		"https://*.example.com",
		"ftp://example.com",
		"https://example.com/path",
		"https://example.com?q=1",
		"https://example.com#frag",
		"https://user:pass@example.com",
		"https://example.com:99999",
		"not-an-origin",
	}
	for _, raw := range invalid {
		t.Run(raw, func(t *testing.T) {
			if _, err := NewOriginPolicy(OriginPolicyOptions{AllowedOrigins: []string{raw}}); err == nil {
				t.Errorf("NewOriginPolicy(%q) err = nil, want validation error", raw)
			}
		})
	}
}

func TestOriginPolicy_Middleware(t *testing.T) {
	var rejectedOrigin string
	policy, err := NewOriginPolicy(OriginPolicyOptions{
		AllowedOrigins:     []string{"https://App.Example.com:8443"},
		AllowLoopback:      true,
		AllowCredentials:   true,
		ExtraAllowHeaders:  []string{"X-Custom-Header", "content-type"},
		ExtraExposeHeaders: []string{"Link"},
		OnRejected: func(_ *http.Request, origin string) {
			rejectedOrigin = origin
		},
	})
	if err != nil {
		t.Fatalf("NewOriginPolicy(valid) err = %v, want nil", err)
	}

	nextCalled := 0
	handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled++
		w.WriteHeader(http.StatusOK)
	}))

	// 1. No Origin header passes through without CORS headers.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || nextCalled != 1 {
		t.Fatalf("Middleware(no Origin) status=%d nextCalled=%d, want 200/1", rr.Code, nextCalled)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Middleware(no Origin) ACAO = %q, want empty", got)
	}

	// 2. Disallowed Origin returns 403 and invokes OnRejected.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Origin", "https://evil.example")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden || nextCalled != 1 {
		t.Fatalf("Middleware(disallowed) status=%d nextCalled=%d, want 403/1", rr.Code, nextCalled)
	}
	if rejectedOrigin != "https://evil.example" {
		t.Errorf("OnRejected origin = %q, want %q", rejectedOrigin, "https://evil.example")
	}

	// 3. Allowed explicit Origin receives CORS headers and calls next.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Origin", "https://app.example.com:8443")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || nextCalled != 2 {
		t.Fatalf("Middleware(allowed explicit) status=%d nextCalled=%d, want 200/2", rr.Code, nextCalled)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com:8443" {
		t.Errorf("ACAO = %q, want %q", got, "https://app.example.com:8443")
	}
	if got := rr.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("ACAC = %q, want %q", got, "true")
	}
	if got := rr.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Vary = %q, want %q", got, "Origin")
	}
	allowHdrs := rr.Header().Get("Access-Control-Allow-Headers")
	for _, wantHdr := range []string{"Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID", "X-Custom-Header"} {
		if !strings.Contains(allowHdrs, wantHdr) {
			t.Errorf("Access-Control-Allow-Headers = %q, missing %q", allowHdrs, wantHdr)
		}
	}
	exposeHdrs := rr.Header().Get("Access-Control-Expose-Headers")
	if !strings.Contains(exposeHdrs, "Mcp-Session-Id") || !strings.Contains(exposeHdrs, "Link") {
		t.Errorf("Access-Control-Expose-Headers = %q, want Mcp-Session-Id and Link", exposeHdrs)
	}

	// 4. Loopback IPv4 & IPv6 Origins work on OPTIONS preflight with 204 without calling next.
	for _, loopbackOrigin := range []string{"http://localhost:6274", "http://127.0.0.1:3000", "http://[::1]:5173"} {
		req = httptest.NewRequest(http.MethodOptions, "/mcp", nil)
		req.Header.Set("Origin", loopbackOrigin)
		rr = httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent || nextCalled != 2 {
			t.Errorf("Middleware(OPTIONS %q) status=%d nextCalled=%d, want 204/2", loopbackOrigin, rr.Code, nextCalled)
		}
		if got := rr.Header().Get("Access-Control-Allow-Origin"); got != loopbackOrigin {
			t.Errorf("Middleware(OPTIONS %q) ACAO = %q, want %q", loopbackOrigin, got, loopbackOrigin)
		}
	}
}
