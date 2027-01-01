package authutil

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRequireScope(t *testing.T) {
	type in struct{}
	type out struct{ OK bool }

	called := false
	gated := RequireScope("admin:access", func(_ context.Context, _ *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, out, error) {
		called = true
		return &mcp.CallToolResult{}, out{OK: true}, nil
	})

	res, _, err := gated(context.Background(), nil, in{})
	if err != nil {
		t.Fatalf("RequireScope(no token) err = %v, want nil", err)
	}
	if !res.IsError || called {
		t.Errorf("RequireScope(no token) IsError=%v called=%v, want true/false", res.IsError, called)
	}

	fallbackGated := RequireScopeWithFallback("admin:access", func(_ context.Context, scope string) bool {
		return scope == "admin:access"
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, out, error) {
		called = true
		return &mcp.CallToolResult{}, out{OK: true}, nil
	})
	res, gotOut, err := fallbackGated(context.Background(), nil, in{})
	if err != nil {
		t.Fatalf("RequireScopeWithFallback(allowed) err = %v, want nil", err)
	}
	if res.IsError || !called || !gotOut.OK {
		t.Errorf("RequireScopeWithFallback(allowed) IsError=%v called=%v OK=%v, want false/true/true", res.IsError, called, gotOut.OK)
	}

	if !TokenInfoHasScope(&sdkauth.TokenInfo{Scopes: []string{"*"}}, "tools:read") {
		t.Error("TokenInfoHasScope(wildcard) = false, want true")
	}
	if TokenInfoHasScope(&sdkauth.TokenInfo{Scopes: []string{"tools:read"}}, "admin:access") {
		t.Error("TokenInfoHasScope(insufficient) = true, want false")
	}
}

func TestRequireAnyScope(t *testing.T) {
	type in struct{}
	type out struct{ OK bool }

	tests := []struct {
		name     string
		info     *sdkauth.TokenInfo
		required []string
		want     bool
	}{
		{name: "nil_token", info: nil, required: []string{"feedback:write"}, want: false},
		{name: "empty_required", info: &sdkauth.TokenInfo{Scopes: []string{"*"}}, required: nil, want: false},
		{name: "blank_required_only", info: &sdkauth.TokenInfo{Scopes: []string{"*"}}, required: []string{""}, want: false},
		{name: "matches_first", info: &sdkauth.TokenInfo{Scopes: []string{"feedback:write"}}, required: []string{"feedback:write", "mcp:write"}, want: true},
		{name: "matches_second", info: &sdkauth.TokenInfo{Scopes: []string{"mcp:write"}}, required: []string{"feedback:write", "mcp:write"}, want: true},
		{name: "matches_wildcard", info: &sdkauth.TokenInfo{Scopes: []string{"*"}}, required: []string{"feedback:write", "mcp:write"}, want: true},
		{name: "no_match", info: &sdkauth.TokenInfo{Scopes: []string{"tools:read"}}, required: []string{"feedback:write", "mcp:write"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := TokenInfoHasAnyScope(tc.info, tc.required...); got != tc.want {
				t.Errorf("TokenInfoHasAnyScope(%+v, %v) = %v, want %v", tc.info, tc.required, got, tc.want)
			}
		})
	}

	called := false
	reqScopes := []string{"feedback:write", "mcp:write"}
	gated := RequireAnyScope(reqScopes, func(_ context.Context, _ *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, out, error) {
		called = true
		return &mcp.CallToolResult{}, out{OK: true}, nil
	})
	// Mutating caller slice after wrapping must not affect RequireAnyScope.
	reqScopes[0] = "mutated"

	res, _, err := gated(t.Context(), nil, in{})
	if err != nil {
		t.Fatalf("RequireAnyScope(no token) err = %v, want nil", err)
	}
	if !res.IsError || called {
		t.Fatalf("RequireAnyScope(no token) IsError=%v called=%v, want true/false", res.IsError, called)
	}
	errText := res.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(errText, `"feedback:write", "mcp:write"`) {
		t.Errorf("RequireAnyScope(no token) text = %q, want quoted scopes", errText)
	}

	fallbackGated := RequireAnyScopeWithFallback(
		[]string{"feedback:write", "mcp:write"},
		func(_ context.Context, scopes []string) bool {
			return len(scopes) == 2 && scopes[1] == "mcp:write"
		},
		func(_ context.Context, _ *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, out, error) {
			called = true
			return &mcp.CallToolResult{}, out{OK: true}, nil
		},
	)
	res, gotOut, err := fallbackGated(t.Context(), nil, in{})
	if err != nil {
		t.Fatalf("RequireAnyScopeWithFallback(allowed) err = %v, want nil", err)
	}
	if res.IsError || !called || !gotOut.OK {
		t.Errorf("RequireAnyScopeWithFallback(allowed) IsError=%v called=%v OK=%v, want false/true/true", res.IsError, called, gotOut.OK)
	}
}

func TestValidateRedirectURI_AndFormat(t *testing.T) {
	if !ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/cb") {
		t.Error("ValidateRedirectURI(http loopback different port) = false, want true")
	}
	if ValidateRedirectURI("https://127.0.0.1:8443/cb", "https://127.0.0.1:9443/cb") {
		t.Error("ValidateRedirectURI(https loopback different port) = true, want false")
	}
	if ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/cb?injected=1") {
		t.Error("ValidateRedirectURI(loopback query mismatch) = true, want false")
	}
	if ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://user@127.0.0.1:54321/cb") {
		t.Error("ValidateRedirectURI(loopback userinfo) = true, want false")
	}
	if ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/cb#frag") {
		t.Error("ValidateRedirectURI(loopback fragment) = true, want false")
	}
	if ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/other") {
		t.Error("ValidateRedirectURI(loopback different path) = true, want false")
	}
	if ValidateRedirectURI("https://app.example.com/cb", "https://evil.example.com/cb") {
		t.Error("ValidateRedirectURI(different HTTPS hosts) = true, want false")
	}

	validFormats := []string{
		"https://app.example.com/cb",
		"http://localhost:9999/callback",
		"http://127.0.0.1:8080/callback",
		"com.example.app:/oauth2redirect/callback",
	}
	for _, uri := range validFormats {
		if !IsValidRedirectURIFormat(uri) {
			t.Errorf("IsValidRedirectURIFormat(%q) = false, want true", uri)
		}
	}

	invalidFormats := []string{
		"http://example.com/callback",
		"https://app.example.com/cb#fragment",
		"https://user:pass@app.example.com/cb",
		"https://app.example.com/a/../b",
		"javascript:alert(1)",
		"data:text/html,hi",
		"file:///etc/passwd",
		"ftp://example.com/cb",
		"customscheme://cb",
	}
	for _, uri := range invalidFormats {
		if IsValidRedirectURIFormat(uri) {
			t.Errorf("IsValidRedirectURIFormat(%q) = true, want false", uri)
		}
	}

	if !ClientAllowsRedirectURI([]string{"http://localhost:3000/cb"}, "http://127.0.0.1:41234/cb") {
		t.Error("ClientAllowsRedirectURI(loopback alias) = false, want true")
	}
	if !ClientAllowsRedirectURI([]string{"https://a.example/cb", "https://b.example/cb"}, "https://b.example/cb") {
		t.Error("ClientAllowsRedirectURI(exact HTTPS match) = false, want true")
	}
	if ClientAllowsRedirectURI([]string{"https://a.example/cb"}, "https://b.example/cb") {
		t.Error("ClientAllowsRedirectURI(mismatched HTTPS) = true, want false")
	}
	if defaultCIMDClient() != defaultCIMDClient() {
		t.Error("defaultCIMDClient returned distinct *http.Client instances, want pooled singleton")
	}
}

func TestFetchCIMD(t *testing.T) {
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client.json":
			_ = json.NewEncoder(w).Encode(ClientMetadata{
				ClientID:     srvURL + "/client.json",
				ClientName:   "Demo Client",
				RedirectURIs: []string{"http://127.0.0.1:8080/callback"},
			})
		case "/redirect.json":
			http.Redirect(w, r, srvURL+"/client.json", http.StatusFound)
		case "/mismatch.json":
			_ = json.NewEncoder(w).Encode(ClientMetadata{
				ClientID:     "https://other.example/client.json",
				RedirectURIs: []string{"http://127.0.0.1:8080/callback"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	doc, err := FetchCIMD(context.Background(), srv.Client(), srvURL+"/client.json")
	if err != nil {
		t.Fatalf("FetchCIMD(valid) err = %v, want nil", err)
	}
	if doc.ClientName != "Demo Client" {
		t.Errorf("FetchCIMD(valid) ClientName = %q, want %q", doc.ClientName, "Demo Client")
	}

	if _, err := FetchCIMD(context.Background(), srv.Client(), srvURL+"/redirect.json"); err == nil {
		t.Error("FetchCIMD(redirect) err = nil, want redirect blocked error")
	}
	if _, err := FetchCIMD(context.Background(), srv.Client(), srvURL+"/mismatch.json"); err == nil {
		t.Error("FetchCIMD(mismatch) err = nil, want mismatch error")
	}

	badURLs := []string{
		"http://example.com/client.json",
		"https://user:pass@example.com/client.json",
		"https://example.com/client.json#frag",
		"https://example.com/a/../client.json",
	}
	for _, u := range badURLs {
		if _, err := FetchCIMD(context.Background(), srv.Client(), u); err == nil {
			t.Errorf("FetchCIMD(%q) err = nil, want invalid URL error", u)
		}
	}

	if _, err := FetchCIMD(context.Background(), nil, srvURL+"/client.json"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Errorf("FetchCIMD(nil client, loopback) err = %v, want SSRF block", err)
	}
}

func TestRequestBaseURL_AndMatchesAnyResource(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	req.Host = "internal.run.app"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "evil.example, mcp.example.com")

	// Default RequestBaseURL ignores untrusted forwarded headers.
	if got := RequestBaseURL(req, ""); got != "http://internal.run.app" {
		t.Errorf("RequestBaseURL(untrusted proxy) = %q, want %q", got, "http://internal.run.app")
	}
	// Trusted proxy hop=1 selects rightmost X-Forwarded-Host and honors X-Forwarded-Proto.
	if got := RequestBaseURLWithProxyHops(req, "", 1); got != "https://mcp.example.com" {
		t.Errorf("RequestBaseURLWithProxyHops(hops=1) = %q, want %q", got, "https://mcp.example.com")
	}
	// Injected host syntax in X-Forwarded-Host falls back to validated r.Host.
	injectedReq := httptest.NewRequest(http.MethodGet, "/", nil)
	injectedReq.Host = "safe.example.com"
	injectedReq.Header.Set("X-Forwarded-Proto", "https")
	injectedReq.Header.Set("X-Forwarded-Host", "evil.com/path?x=1#frag")
	if got := RequestBaseURLWithProxyHops(injectedReq, "", 1); got != "https://safe.example.com" {
		t.Errorf("RequestBaseURLWithProxyHops(injected host) = %q, want %q", got, "https://safe.example.com")
	}
	if got := RequestBaseURL(req, "https://override.example.com/"); got != "https://override.example.com" {
		t.Errorf("RequestBaseURL(override) = %q, want %q", got, "https://override.example.com")
	}

	// Multi-value X-Forwarded-Proto selects the N-th rightmost hop.
	multiProto := httptest.NewRequest(http.MethodGet, "/", nil)
	multiProto.Host = "internal.run.app"
	multiProto.Header.Add("X-Forwarded-Proto", "http, https")
	multiProto.Header.Add("X-Forwarded-Host", "spoof.example, edge.example.com")
	if got := RequestBaseURLWithProxyHops(multiProto, "", 1); got != "https://edge.example.com" {
		t.Errorf("RequestBaseURLWithProxyHops(proto=http,https hops=1) = %q, want %q", got, "https://edge.example.com")
	}
	multiProto2 := httptest.NewRequest(http.MethodGet, "/", nil)
	multiProto2.Host = "internal.run.app"
	multiProto2.Header.Add("X-Forwarded-Proto", "https")
	multiProto2.Header.Add("X-Forwarded-Proto", "http")
	multiProto2.Header.Add("X-Forwarded-Host", "edge.example.com, mesh.internal")
	if got := RequestBaseURLWithProxyHops(multiProto2, "", 2); got != "https://edge.example.com" {
		t.Errorf("RequestBaseURLWithProxyHops(proto=[https,http] hops=2) = %q, want %q", got, "https://edge.example.com")
	}
	if got := RequestBaseURLWithProxyHops(multiProto2, "", 1); got != "http://mesh.internal" {
		t.Errorf("RequestBaseURLWithProxyHops(proto=[https,http] hops=1) = %q, want %q", got, "http://mesh.internal")
	}

	if !MatchesAnyResource([]string{"https://mcp.example.com/mcp"}, "https://mcp.example.com/mcp", "https://mcp.example.com/sse") {
		t.Error("MatchesAnyResource(matching) = false, want true")
	}
	if MatchesAnyResource([]string{"https://other.example.com/mcp"}, "https://mcp.example.com/mcp") {
		t.Error("MatchesAnyResource(non-matching) = true, want false")
	}
}
