package authutil

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func TestPKCE_ValidationAndVerification(t *testing.T) {
	// RFC 7636 Appendix B test vector.
	rfcVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if !IsValidPKCEVerifier(rfcVerifier) {
		t.Errorf("IsValidPKCEVerifier(%q) = false, want true", rfcVerifier)
	}
	if !IsValidPKCEChallenge(rfcChallenge) {
		t.Errorf("IsValidPKCEChallenge(%q) = false, want true", rfcChallenge)
	}
	if !VerifyPKCEVerifier(rfcVerifier, rfcChallenge) {
		t.Errorf("VerifyPKCEVerifier(%q, %q) = false, want true", rfcVerifier, rfcChallenge)
	}

	// Valid verifier with '.' and '~' unreserved chars and max length 128.
	longVerifier := strings.Repeat("aB0-._~1", 16)
	sum := sha256.Sum256([]byte(longVerifier))
	longChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !VerifyPKCEVerifier(longVerifier, longChallenge) {
		t.Errorf("VerifyPKCEVerifier(128-char verifier) = false, want true")
	}

	invalidVerifiers := []string{
		"",
		strings.Repeat("a", 42),
		strings.Repeat("a", 129),
		strings.Repeat("a", 42) + "+",
		strings.Repeat("a", 42) + "/",
		strings.Repeat("a", 42) + "=",
		strings.Repeat("a", 42) + " ",
	}
	for _, v := range invalidVerifiers {
		if IsValidPKCEVerifier(v) {
			t.Errorf("IsValidPKCEVerifier(%q) = true, want false", v)
		}
		if VerifyPKCEVerifier(v, rfcChallenge) {
			t.Errorf("VerifyPKCEVerifier(%q, %q) = true, want false", v, rfcChallenge)
		}
	}

	invalidChallenges := []string{
		"",
		strings.Repeat("a", 42),
		strings.Repeat("a", 44),
		strings.Repeat("a", 42) + "=",
		strings.Repeat("a", 42) + "+",
		strings.Repeat("a", 42) + ".",
	}
	for _, ch := range invalidChallenges {
		if IsValidPKCEChallenge(ch) {
			t.Errorf("IsValidPKCEChallenge(%q) = true, want false", ch)
		}
	}

	if VerifyPKCEVerifier(rfcVerifier, longChallenge) {
		t.Errorf("VerifyPKCEVerifier(mismatched) = true, want false")
	}
}

func TestParseAuthorizeRequest_AndBuildRedirect(t *testing.T) {
	validChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	validValues := url.Values{
		"response_type":         {"code"},
		"client_id":             {"https://client.example/metadata.json"},
		"redirect_uri":          {"http://127.0.0.1:8080/callback?mode=cli"},
		"state":                 {"xyz-123"},
		"code_challenge":        {validChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {"https://mcp.example.com/mcp"},
		"scope":                 {"tools:read"},
	}

	req, err := ParseAuthorizeRequest(validValues)
	if err != nil {
		t.Fatalf("ParseAuthorizeRequest(valid) err = %v, want nil", err)
	}
	if req.ClientID != "https://client.example/metadata.json" || req.State != "xyz-123" || req.Resource != "https://mcp.example.com/mcp" {
		t.Errorf("ParseAuthorizeRequest(valid) = %+v, unexpected fields", req)
	}

	badCases := []struct {
		name   string
		mutate func(url.Values)
	}{
		{name: "wrong_response_type", mutate: func(v url.Values) { v.Set("response_type", "token") }},
		{name: "missing_client_id", mutate: func(v url.Values) { v.Del("client_id") }},
		{name: "missing_redirect_uri", mutate: func(v url.Values) { v.Del("redirect_uri") }},
		{name: "unsafe_redirect_uri", mutate: func(v url.Values) { v.Set("redirect_uri", "javascript:alert(1)") }},
		{name: "plain_pkce_method", mutate: func(v url.Values) { v.Set("code_challenge_method", "plain") }},
		{name: "short_pkce_challenge", mutate: func(v url.Values) { v.Set("code_challenge", "too-short") }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cloned := url.Values{}
			for k, vals := range validValues {
				cloned[k] = append([]string(nil), vals...)
			}
			tc.mutate(cloned)
			if got, err := ParseAuthorizeRequest(cloned); err == nil {
				t.Errorf("ParseAuthorizeRequest(%v) = %+v, nil; want error", cloned, got)
			}
		})
	}

	redir, err := BuildAuthorizationRedirect(req.RedirectURI, "code-abc", req.State, "https://mcp.example.com")
	if err != nil {
		t.Fatalf("BuildAuthorizationRedirect(%q) err = %v, want nil", req.RedirectURI, err)
	}
	parsed, err := url.Parse(redir)
	if err != nil {
		t.Fatalf("url.Parse(%q) err = %v", redir, err)
	}
	q := parsed.Query()
	if q.Get("mode") != "cli" || q.Get("code") != "code-abc" || q.Get("state") != "xyz-123" || q.Get("iss") != "https://mcp.example.com" {
		t.Errorf("BuildAuthorizationRedirect(%q) query = %v, want mode/code/state/iss", req.RedirectURI, q)
	}

	if _, err := BuildAuthorizationRedirect("javascript:alert(1)", "code", "st", "https://iss"); err == nil {
		t.Error("BuildAuthorizationRedirect(javascript:) err = nil, want error")
	}
	if _, err := BuildAuthorizationRedirect("https://app.example/cb", "", "st", "https://iss"); err == nil {
		t.Error("BuildAuthorizationRedirect(empty code) err = nil, want error")
	}
	if _, err := BuildAuthorizationRedirect("https://app.example/cb", "code", "st", ""); err == nil {
		t.Error("BuildAuthorizationRedirect(empty issuer) err = nil, want error")
	}
}

func TestCIMDCache_CachingETagSingleflightAndLRU(t *testing.T) {
	var hits atomic.Int32
	var etagVersion atomic.Int32
	etagVersion.Store(1)
	gate := make(chan struct{})
	var gateActive atomic.Bool

	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if gateActive.Load() {
			<-gate
		}
		switch r.URL.Path {
		case "/cached.json":
			etag := fmt.Sprintf(`"v%d"`, etagVersion.Load())
			if r.Header.Get("If-None-Match") == etag {
				w.Header().Set("Cache-Control", "public, max-age=120")
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=120")
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode(ClientMetadata{
				ClientID:     srvURL + "/cached.json",
				ClientName:   fmt.Sprintf("Client v%d", etagVersion.Load()),
				RedirectURIs: []string{"http://127.0.0.1:8080/cb"},
			})
		case "/nostore.json":
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(ClientMetadata{
				ClientID:     srvURL + "/nostore.json",
				ClientName:   "Ephemeral",
				RedirectURIs: []string{"http://127.0.0.1:8080/cb"},
			})
		default:
			w.Header().Set("Cache-Control", "max-age=600")
			_ = json.NewEncoder(w).Encode(ClientMetadata{
				ClientID:     srvURL + r.URL.Path,
				ClientName:   r.URL.Path,
				RedirectURIs: []string{"http://127.0.0.1:8080/cb"},
			})
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	var mu sync.Mutex
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	cache := NewCIMDCache(&CIMDCacheOptions{
		Client:     srv.Client(),
		MaxEntries: 2,
		DefaultTTL: 60 * time.Second,
		MinTTL:     30 * time.Second,
		MaxTTL:     300 * time.Second,
		Now:        clock,
	})

	// First fetch misses cache.
	doc, err := cache.Resolve(t.Context(), srvURL+"/cached.json")
	if err != nil {
		t.Fatalf("Resolve(first) err = %v", err)
	}
	if doc.ClientName != "Client v1" || hits.Load() != 1 {
		t.Fatalf("Resolve(first) name=%q hits=%d, want Client v1 / 1", doc.ClientName, hits.Load())
	}

	// Second fetch within max-age=120 serves from cache (0 extra hits).
	advance(60 * time.Second)
	doc, err = cache.Resolve(t.Context(), srvURL+"/cached.json")
	if err != nil {
		t.Fatalf("Resolve(cached) err = %v", err)
	}
	if doc.ClientName != "Client v1" || hits.Load() != 1 {
		t.Fatalf("Resolve(cached) name=%q hits=%d, want Client v1 / 1", doc.ClientName, hits.Load())
	}

	// After expiry, sends If-None-Match and handles 304 Not Modified.
	advance(90 * time.Second)
	doc, err = cache.Resolve(t.Context(), srvURL+"/cached.json")
	if err != nil {
		t.Fatalf("Resolve(304 revalidate) err = %v", err)
	}
	if doc.ClientName != "Client v1" || hits.Load() != 2 {
		t.Fatalf("Resolve(304 revalidate) name=%q hits=%d, want Client v1 / 2", doc.ClientName, hits.Load())
	}

	// After expiry with changed ETag, serves updated document.
	etagVersion.Store(2)
	advance(130 * time.Second)
	doc, err = cache.Resolve(t.Context(), srvURL+"/cached.json")
	if err != nil {
		t.Fatalf("Resolve(200 refresh) err = %v", err)
	}
	if doc.ClientName != "Client v2" || hits.Load() != 3 {
		t.Fatalf("Resolve(200 refresh) name=%q hits=%d, want Client v2 / 3", doc.ClientName, hits.Load())
	}

	// no-store responses are never cached.
	if _, err := cache.Resolve(t.Context(), srvURL+"/nostore.json"); err != nil {
		t.Fatalf("Resolve(nostore #1) err = %v", err)
	}
	if _, err := cache.Resolve(t.Context(), srvURL+"/nostore.json"); err != nil {
		t.Fatalf("Resolve(nostore #2) err = %v", err)
	}
	if hits.Load() != 5 {
		t.Errorf("Resolve(nostore) hits = %d, want 5", hits.Load())
	}

	// Concurrent burst on same URL coalesces into 1 outbound request.
	hitsBeforeBurst := hits.Load()
	gateActive.Store(true)
	const burst = 16
	var wg sync.WaitGroup
	errs := make(chan error, burst)
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cache.Resolve(t.Context(), srvURL+"/burst.json")
			errs <- err
		}()
	}
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	gateActive.Store(false)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("Resolve(burst) err = %v, want nil", err)
		}
	}
	if got := hits.Load() - hitsBeforeBurst; got != 1 {
		t.Errorf("Resolve(burst of %d) outbound hits = %d, want 1", burst, got)
	}

	// LRU cap MaxEntries=2 evicts oldest entry.
	if _, err := cache.Resolve(t.Context(), srvURL+"/third.json"); err != nil {
		t.Fatalf("Resolve(third) err = %v", err)
	}
	if cache.Len() != 2 {
		t.Errorf("CIMDCache.Len() = %d, want 2", cache.Len())
	}

	// Invalid URL fails before hitting network.
	if _, err := cache.Resolve(t.Context(), "http://insecure.example/client.json"); err == nil {
		t.Error("Resolve(http URL) err = nil, want error")
	}
}

func TestCIMDCache_BoundsConcurrentOutboundFetches(t *testing.T) {
	var inFlight atomic.Int32
	var peak atomic.Int32
	gate := make(chan struct{})

	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		<-gate
		inFlight.Add(-1)
		_ = json.NewEncoder(w).Encode(ClientMetadata{
			ClientID:     srvURL + r.URL.Path,
			ClientName:   r.URL.Path,
			RedirectURIs: []string{"http://127.0.0.1:8080/cb"},
		})
	}))
	defer srv.Close()
	srvURL = srv.URL

	cache := NewCIMDCache(&CIMDCacheOptions{
		Client:               srv.Client(),
		MaxConcurrentFetches: 2,
	})

	// Launch 2 fetches that occupy both semaphore slots.
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = cache.Resolve(t.Context(), fmt.Sprintf("%s/slot-%d.json", srvURL, idx))
		}(i)
	}
	deadline := time.Now().Add(2 * time.Second)
	for inFlight.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// A third unique URL with a short timeout must fail fast on ctx cancellation
	// while waiting for a semaphore slot rather than spawning a 3rd outbound fetch.
	shortCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := cache.Resolve(shortCtx, srvURL+"/blocked.json"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Resolve(semaphore full, short timeout) err = %v, want context.DeadlineExceeded", err)
	}

	close(gate)
	wg.Wait()

	if got := peak.Load(); got > 2 {
		t.Errorf("CIMDCache peak concurrent outbound fetches = %d, want <= 2", got)
	}
}

func TestValidatePublicClientRegistration(t *testing.T) {
	valid := &oauthex.ClientRegistrationMetadata{
		ClientName:              "MCP Inspector",
		RedirectURIs:            []string{"http://127.0.0.1:6274/callback", "https://app.example.com/cb"},
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
	}
	if err := ValidatePublicClientRegistration(valid, nil); err != nil {
		t.Errorf("ValidatePublicClientRegistration(valid) err = %v, want nil", err)
	}

	minimal := &oauthex.ClientRegistrationMetadata{
		RedirectURIs: []string{"com.example.app:/oauth/cb"},
	}
	if err := ValidatePublicClientRegistration(minimal, nil); err != nil {
		t.Errorf("ValidatePublicClientRegistration(minimal) err = %v, want nil", err)
	}

	withRefresh := &oauthex.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://app.example.com/cb"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	}
	if err := ValidatePublicClientRegistration(withRefresh, &PublicClientRegistrationOptions{
		AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
	}); err != nil {
		t.Errorf("ValidatePublicClientRegistration(with refresh_token allowed) err = %v, want nil", err)
	}

	invalidCases := []struct {
		name string
		meta *oauthex.ClientRegistrationMetadata
	}{
		{name: "nil_meta", meta: nil},
		{name: "empty_redirects", meta: &oauthex.ClientRegistrationMetadata{}},
		{name: "too_many_redirects", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{
				"https://a.example/1", "https://a.example/2", "https://a.example/3",
			},
		}},
		{name: "bad_redirect_scheme", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{"javascript:alert(1)"},
		}},
		{name: "confidential_auth_method", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs:            []string{"https://app.example/cb"},
			TokenEndpointAuthMethod: "client_secret_basic",
		}},
		{name: "disallowed_grant_type", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{"https://app.example/cb"},
			GrantTypes:   []string{"client_credentials"},
		}},
		{name: "disallowed_response_type", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs:  []string{"https://app.example/cb"},
			ResponseTypes: []string{"token"},
		}},
		{name: "control_char_client_name", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{"https://app.example/cb"},
			ClientName:   "Evil\r\nName",
		}},
		{name: "oversized_client_name", meta: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{"https://app.example/cb"},
			ClientName:   strings.Repeat("a", 300),
		}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &PublicClientRegistrationOptions{MaxRedirectURIs: 2}
			if err := ValidatePublicClientRegistration(tc.meta, opts); err == nil {
				t.Errorf("ValidatePublicClientRegistration(%+v) = nil, want error", tc.meta)
			}
		})
	}
}

func TestMetadataHandlers_RFC8414AndRFC9728(t *testing.T) {
	asHandler := AuthServerMetadataHandler(func(r *http.Request) *oauthex.AuthServerMeta {
		base := RequestBaseURLWithProxyHops(r, "", 1)
		meta := &oauthex.AuthServerMeta{
			Issuer:                                     base,
			AuthorizationEndpoint:                      base + "/authorize",
			TokenEndpoint:                              base + "/token",
			ResponseTypesSupported:                     []string{"code"},
			GrantTypesSupported:                        []string{"authorization_code"},
			CodeChallengeMethodsSupported:              []string{"S256"},
			TokenEndpointAuthMethodsSupported:          []string{"none"},
			ClientIDMetadataDocumentSupported:          true,
			AuthorizationResponseIssParameterSupported: true,
		}
		if r.URL.Query().Get("jwks") == "1" {
			meta.JWKSURI = base + "/.well-known/jwks.json"
		}
		return meta
	})

	// CORS preflight.
	optReq := httptest.NewRequest(http.MethodOptions, "/.well-known/oauth-authorization-server", nil)
	optRec := httptest.NewRecorder()
	asHandler.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent || optRec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("AuthServerMetadataHandler(OPTIONS) status=%d acao=%q, want 204/*", optRec.Code, optRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// Non-GET rejected.
	postReq := httptest.NewRequest(http.MethodPost, "/.well-known/oauth-authorization-server", nil)
	postRec := httptest.NewRecorder()
	asHandler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("AuthServerMetadataHandler(POST) status=%d, want 405", postRec.Code)
	}

	// Symmetric/HMAC AS omits empty jwks_uri.
	getReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	getReq.Header.Set("X-Forwarded-Proto", "https")
	getReq.Header.Set("X-Forwarded-Host", "mcp.example.com")
	getRec := httptest.NewRecorder()
	asHandler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("AuthServerMetadataHandler(GET) status=%d, want 200", getRec.Code)
	}
	var raw map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("json.Unmarshal(AS metadata) err = %v", err)
	}
	if _, exists := raw["jwks_uri"]; exists {
		t.Errorf("AuthServerMetadataHandler(empty JWKSURI) emitted jwks_uri=%v, want omitted", raw["jwks_uri"])
	}
	if raw["issuer"] != "https://mcp.example.com" || raw["client_id_metadata_document_supported"] != true {
		t.Errorf("AuthServerMetadataHandler(GET) payload = %v, unexpected issuer/CIMD", raw)
	}

	// Asymmetric AS with JWKSURI emits jwks_uri.
	jwksReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server?jwks=1", nil)
	jwksReq.Header.Set("X-Forwarded-Proto", "https")
	jwksReq.Header.Set("X-Forwarded-Host", "mcp.example.com")
	jwksRec := httptest.NewRecorder()
	asHandler.ServeHTTP(jwksRec, jwksReq)
	var rawJWKS map[string]any
	if err := json.Unmarshal(jwksRec.Body.Bytes(), &rawJWKS); err != nil {
		t.Fatalf("json.Unmarshal(AS metadata w/ JWKS) err = %v", err)
	}
	if rawJWKS["jwks_uri"] != "https://mcp.example.com/.well-known/jwks.json" {
		t.Errorf("AuthServerMetadataHandler(with JWKSURI) jwks_uri = %v, want URL", rawJWKS["jwks_uri"])
	}

	// Dynamic RFC 9728 handler.
	prmHandler := ProtectedResourceMetadataHandler(func(r *http.Request) *oauthex.ProtectedResourceMetadata {
		base := RequestBaseURLWithProxyHops(r, "", 1)
		res := base + "/mcp"
		if strings.HasSuffix(r.URL.Path, "/sse") {
			res = base + "/sse"
		}
		return &oauthex.ProtectedResourceMetadata{
			Resource:             res,
			AuthorizationServers: []string{base},
		}
	})
	prmReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/sse", nil)
	prmReq.Header.Set("X-Forwarded-Proto", "https")
	prmReq.Header.Set("X-Forwarded-Host", "api.example.com")
	prmRec := httptest.NewRecorder()
	prmHandler.ServeHTTP(prmRec, prmReq)
	if prmRec.Code != http.StatusOK {
		t.Fatalf("ProtectedResourceMetadataHandler(GET /sse) status=%d, want 200", prmRec.Code)
	}
	var prm oauthex.ProtectedResourceMetadata
	if err := json.Unmarshal(prmRec.Body.Bytes(), &prm); err != nil {
		t.Fatalf("json.Unmarshal(PRM) err = %v", err)
	}
	if prm.Resource != "https://api.example.com/sse" {
		t.Errorf("ProtectedResourceMetadataHandler(GET /sse) Resource = %q, want %q", prm.Resource, "https://api.example.com/sse")
	}
}

func TestChallengeAndDynamicBearerMiddleware(t *testing.T) {
	// WriteOAuthError sets no-store and JSON fields.
	errRec := httptest.NewRecorder()
	WriteOAuthError(errRec, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
	if errRec.Code != http.StatusBadRequest || errRec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("WriteOAuthError status=%d cache-control=%q, want 400/no-store", errRec.Code, errRec.Header().Get("Cache-Control"))
	}
	var errBody map[string]string
	if err := json.Unmarshal(errRec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("json.Unmarshal(WriteOAuthError) err = %v", err)
	}
	if errBody["error"] != "invalid_grant" || errBody["error_description"] != "PKCE verification failed" {
		t.Errorf("WriteOAuthError body = %v, unexpected fields", errBody)
	}

	// FormatBearerChallenge strips CRLF and escapes quotes/backslashes.
	hdr := FormatBearerChallenge(BearerChallenge{
		Error:               "invalid_token",
		ErrorDescription:    "bad \"token\"\r\nX-Injected: evil",
		ResourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource",
	})
	if strings.ContainsAny(hdr, "\r\n") {
		t.Errorf("FormatBearerChallenge emitted control chars: %q", hdr)
	}
	if !strings.Contains(hdr, `error="invalid_token"`) || !strings.Contains(hdr, `error_description="bad \"token\"X-Injected: evil"`) {
		t.Errorf("FormatBearerChallenge = %q, unexpected quoting", hdr)
	}

	// WriteBearerChallenge sets header and no-store.
	chRec := httptest.NewRecorder()
	WriteBearerChallenge(chRec, http.StatusUnauthorized, BearerChallenge{Error: "invalid_token"}, "unauthorized")
	if chRec.Code != http.StatusUnauthorized || chRec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` || chRec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("WriteBearerChallenge code=%d www=%q cc=%q", chRec.Code, chRec.Header().Get("WWW-Authenticate"), chRec.Header().Get("Cache-Control"))
	}

	// RequireBearerTokenDynamic tests.
	var metaCalls atomic.Int32
	verifier := func(_ context.Context, token string, _ *http.Request) (*sdkauth.TokenInfo, error) {
		switch token {
		case "good-token":
			return &sdkauth.TokenInfo{
				UserID:     "alice@example.com",
				Scopes:     []string{"tools:read"},
				Expiration: time.Now().Add(time.Hour),
			}, nil
		case "low-scope":
			return &sdkauth.TokenInfo{
				UserID:     "bob@example.com",
				Scopes:     []string{"other"},
				Expiration: time.Now().Add(time.Hour),
			}, nil
		case "db-down":
			return nil, &UnavailableError{
				RetryAfter: 12 * time.Second,
				Err:        errors.New("firestore deadline exceeded on internal-project-123"),
			}
		case "db-down-default":
			return nil, fmt.Errorf("%w: redis timeout", ErrTemporarilyUnavailable)
		default:
			return nil, fmt.Errorf("%w: unknown token", sdkauth.ErrInvalidToken)
		}
	}

	mw := RequireBearerTokenDynamic(verifier, &DynamicBearerOptions{
		ResourceMetadataURLFunc: func(r *http.Request) string {
			metaCalls.Add(1)
			return RequestBaseURLWithProxyHops(r, "", 1) + "/.well-known/oauth-protected-resource"
		},
		Scopes:            []string{"tools:read"},
		DefaultRetryAfter: 7 * time.Second,
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app-forbidden" {
			http.Error(w, "app acl denied", http.StatusForbidden)
			return
		}
		info := sdkauth.TokenInfoFromContext(r.Context())
		if info == nil {
			http.Error(w, "missing token info", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(info.UserID))
	}))

	// 1. Valid token -> 200 OK, TokenInfo populated, metaURLFunc NOT called.
	okReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	okReq.Header.Set("Authorization", "Bearer good-token")
	okReq.Header.Set("X-Forwarded-Proto", "https")
	okReq.Header.Set("X-Forwarded-Host", "tenant-a.example.com")
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || okRec.Body.String() != "alice@example.com" {
		t.Fatalf("RequireBearerTokenDynamic(valid) status=%d body=%q, want 200/alice@example.com", okRec.Code, okRec.Body.String())
	}
	if metaCalls.Load() != 0 {
		t.Errorf("RequireBearerTokenDynamic(valid) metaURLFunc calls = %d, want 0", metaCalls.Load())
	}

	// 2. Downstream handler 403 after valid auth is untouched.
	aclReq := httptest.NewRequest(http.MethodGet, "/app-forbidden", nil)
	aclReq.Header.Set("Authorization", "Bearer good-token")
	aclRec := httptest.NewRecorder()
	handler.ServeHTTP(aclRec, aclReq)
	if aclRec.Code != http.StatusForbidden || aclRec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("RequireBearerTokenDynamic(downstream 403) status=%d www=%q, want 403/empty", aclRec.Code, aclRec.Header().Get("WWW-Authenticate"))
	}

	// 3. Missing token -> 401 with dynamic per-host resource_metadata.
	noTokReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	noTokReq.Header.Set("X-Forwarded-Proto", "https")
	noTokReq.Header.Set("X-Forwarded-Host", "tenant-b.example.com")
	noTokRec := httptest.NewRecorder()
	handler.ServeHTTP(noTokRec, noTokReq)
	wantMetaB := `resource_metadata="https://tenant-b.example.com/.well-known/oauth-protected-resource"`
	if noTokRec.Code != http.StatusUnauthorized || !strings.Contains(noTokRec.Header().Get("WWW-Authenticate"), wantMetaB) {
		t.Errorf("RequireBearerTokenDynamic(missing) status=%d www=%q, want 401 with %s", noTokRec.Code, noTokRec.Header().Get("WWW-Authenticate"), wantMetaB)
	}

	// 4. Invalid token -> 401 with error="invalid_token" and dynamic resource_metadata.
	badTokReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	badTokReq.Header.Set("Authorization", "Bearer bogus")
	badTokReq.Header.Set("X-Forwarded-Proto", "https")
	badTokReq.Header.Set("X-Forwarded-Host", "tenant-c.example.com")
	badTokRec := httptest.NewRecorder()
	handler.ServeHTTP(badTokRec, badTokReq)
	badWWW := badTokRec.Header().Get("WWW-Authenticate")
	if badTokRec.Code != http.StatusUnauthorized || !strings.Contains(badWWW, `error="invalid_token"`) || !strings.Contains(badWWW, "tenant-c.example.com") {
		t.Errorf("RequireBearerTokenDynamic(invalid) status=%d www=%q", badTokRec.Code, badWWW)
	}

	// 5. Insufficient scope -> 403 with error="insufficient_scope" and dynamic resource_metadata.
	scopeReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	scopeReq.Header.Set("Authorization", "Bearer low-scope")
	scopeReq.Header.Set("X-Forwarded-Proto", "https")
	scopeReq.Header.Set("X-Forwarded-Host", "tenant-d.example.com")
	scopeRec := httptest.NewRecorder()
	handler.ServeHTTP(scopeRec, scopeReq)
	scopeWWW := scopeRec.Header().Get("WWW-Authenticate")
	if scopeRec.Code != http.StatusForbidden || !strings.Contains(scopeWWW, `error="insufficient_scope"`) || !strings.Contains(scopeWWW, "tenant-d.example.com") {
		t.Errorf("RequireBearerTokenDynamic(insufficient_scope) status=%d www=%q", scopeRec.Code, scopeWWW)
	}

	// 6. Transient backend outage -> 503 + Retry-After, no WWW-Authenticate, no internal error leak.
	unavailReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	unavailReq.Header.Set("Authorization", "Bearer db-down")
	unavailRec := httptest.NewRecorder()
	handler.ServeHTTP(unavailRec, unavailReq)
	if unavailRec.Code != http.StatusServiceUnavailable {
		t.Errorf("RequireBearerTokenDynamic(db-down) status=%d, want 503", unavailRec.Code)
	}
	if unavailRec.Header().Get("Retry-After") != "12" {
		t.Errorf("RequireBearerTokenDynamic(db-down) Retry-After=%q, want 12", unavailRec.Header().Get("Retry-After"))
	}
	if unavailRec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("RequireBearerTokenDynamic(db-down) WWW-Authenticate=%q, want empty", unavailRec.Header().Get("WWW-Authenticate"))
	}
	if strings.Contains(unavailRec.Body.String(), "firestore") || strings.Contains(unavailRec.Body.String(), "internal-project-123") {
		t.Errorf("RequireBearerTokenDynamic(db-down) leaked internal error in body: %q", unavailRec.Body.String())
	}

	// 7. Wrapped ErrTemporarilyUnavailable uses DefaultRetryAfter (7s).
	unavailDefReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	unavailDefReq.Header.Set("Authorization", "Bearer db-down-default")
	unavailDefRec := httptest.NewRecorder()
	handler.ServeHTTP(unavailDefRec, unavailDefReq)
	if unavailDefRec.Code != http.StatusServiceUnavailable || unavailDefRec.Header().Get("Retry-After") != "7" {
		t.Errorf("RequireBearerTokenDynamic(db-down-default) status=%d Retry-After=%q, want 503/7", unavailDefRec.Code, unavailDefRec.Header().Get("Retry-After"))
	}
}
