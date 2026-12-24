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

	// Missing TokenInfo -> denied.
	res, _, err := gated(context.Background(), nil, in{})
	if err != nil {
		t.Fatalf("RequireScope(no token) err = %v, want nil", err)
	}
	if !res.IsError || called {
		t.Errorf("RequireScope(no token) IsError=%v called=%v, want true/false", res.IsError, called)
	}

	// Token with wildcard scope -> allowed via RequireBearerToken-injected TokenInfo.
	// Use RequireScopeWithFallback to test positive authorization cleanly.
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

func TestValidateRedirectURI_AndFormat(t *testing.T) {
	if !ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/cb") {
		t.Error("ValidateRedirectURI(loopback different port) = false, want true")
	}
	if ValidateRedirectURI("http://127.0.0.1:8080/cb", "http://127.0.0.1:54321/other") {
		t.Error("ValidateRedirectURI(loopback different path) = true, want false")
	}
	if ValidateRedirectURI("https://app.example.com/cb", "https://evil.example.com/cb") {
		t.Error("ValidateRedirectURI(different HTTPS hosts) = true, want false")
	}
	if !IsValidRedirectURIFormat("https://app.example.com/cb") {
		t.Error("IsValidRedirectURIFormat(https) = false, want true")
	}
	if !IsValidRedirectURIFormat("http://localhost:9999/callback") {
		t.Error("IsValidRedirectURIFormat(http localhost) = false, want true")
	}
	if IsValidRedirectURIFormat("http://example.com/callback") {
		t.Error("IsValidRedirectURIFormat(non-loopback http) = true, want false")
	}
	if IsValidRedirectURIFormat("javascript:alert(1)") {
		t.Error("IsValidRedirectURIFormat(javascript) = true, want false")
	}
	if !ClientAllowsRedirectURI([]string{"http://localhost:3000/cb"}, "http://127.0.0.1:41234/cb") {
		t.Error("ClientAllowsRedirectURI(loopback alias) = false, want true")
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

	// Inject srv.Client() in unit test so loopback TLS succeeds; default nil uses SafeHTTPClient().
	doc, err := FetchCIMD(context.Background(), srv.Client(), srvURL+"/client.json")
	if err != nil {
		t.Fatalf("FetchCIMD(valid) err = %v, want nil", err)
	}
	if doc.ClientName != "Demo Client" {
		t.Errorf("FetchCIMD(valid) ClientName = %q, want %q", doc.ClientName, "Demo Client")
	}

	if _, err := FetchCIMD(context.Background(), srv.Client(), srvURL+"/mismatch.json"); err == nil {
		t.Error("FetchCIMD(mismatch) err = nil, want mismatch error")
	}
	if _, err := FetchCIMD(context.Background(), nil, "http://example.com/client.json"); err == nil {
		t.Error("FetchCIMD(non-HTTPS) err = nil, want invalid URL error")
	}
	if _, err := FetchCIMD(context.Background(), nil, srvURL+"/client.json"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Errorf("FetchCIMD(nil client, loopback) err = %v, want SSRF block", err)
	}
}

func TestRequestBaseURL_AndMatchesAnyResource(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	req.Host = "internal.run.app"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "mcp.example.com, proxy.internal")

	if got := RequestBaseURL(req, ""); got != "https://mcp.example.com" {
		t.Errorf("RequestBaseURL(forwarded) = %q, want %q", got, "https://mcp.example.com")
	}
	if got := RequestBaseURL(req, "https://override.example.com/"); got != "https://override.example.com" {
		t.Errorf("RequestBaseURL(override) = %q, want %q", got, "https://override.example.com")
	}

	if !MatchesAnyResource([]string{"https://mcp.example.com/mcp"}, "https://mcp.example.com/mcp", "https://mcp.example.com/sse") {
		t.Error("MatchesAnyResource(matching) = false, want true")
	}
	if MatchesAnyResource([]string{"https://other.example.com/mcp"}, "https://mcp.example.com/mcp") {
		t.Error("MatchesAnyResource(non-matching) = true, want false")
	}
}
