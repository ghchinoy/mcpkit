// Package authutil provides stateless OAuth 2.1 and MCP authorization helpers:
// generic per-tool RequireScope / RequireAnyScope gating on go-sdk/auth,
// SSRF-safe Client ID Metadata Document (CIMD) resolution and caching,
// RFC 7636 PKCE S256 and RFC 9207 authorization redirect helpers, RFC 7591
// public-client DCR validation, RFC 8414 / RFC 9728 discovery handlers,
// RFC 6749/6750 error and WWW-Authenticate challenge helpers, RFC 8252 loopback
// redirect validation, RFC 8707 resource matching, and proxy-aware
// RequestBaseURL derivation.
package authutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ghchinoy/mcpkit/netsec"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// MaxCIMDResponseBytes caps Client ID Metadata Document JSON responses (64 KiB).
const MaxCIMDResponseBytes = 64 * 1024

// ClientMetadata represents an OAuth 2.1 public client registered via RFC 7591
// Dynamic Client Registration or resolved via a Client ID Metadata Document.
type ClientMetadata struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`
	IssuedAt     int64    `json:"client_id_issued_at,omitempty"`
}

// TokenInfoHasScope reports whether info grants requiredScope (or wildcard "*").
func TokenInfoHasScope(info *sdkauth.TokenInfo, requiredScope string) bool {
	if info == nil || requiredScope == "" {
		return false
	}
	for _, s := range info.Scopes {
		if s == requiredScope || s == "*" {
			return true
		}
	}
	return false
}

// TokenInfoHasAnyScope reports whether info grants at least one non-empty scope
// in requiredScopes (or wildcard "*").
func TokenInfoHasAnyScope(info *sdkauth.TokenInfo, requiredScopes ...string) bool {
	if info == nil || len(requiredScopes) == 0 {
		return false
	}
	for _, required := range requiredScopes {
		if TokenInfoHasScope(info, required) {
			return true
		}
	}
	return false
}

// RequireScope wraps a typed MCP tool handler so calls lacking requiredScope in
// go-sdk auth.TokenInfo return a structured Permission Denied tool error.
func RequireScope[In, Out any](
	requiredScope string,
	handler func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error) {
	return RequireScopeWithFallback(requiredScope, nil, handler)
}

// RequireScopeWithFallback behaves like RequireScope and consults fallback
// (when non-nil) if go-sdk auth.TokenInfo is absent or does not grant the scope.
// Downstream servers migrating from custom context claims can supply fallback
// without coupling mcpkit to a specific JWT library.
func RequireScopeWithFallback[In, Out any](
	requiredScope string,
	fallback func(ctx context.Context, requiredScope string) bool,
	handler func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest, args In) (*mcp.CallToolResult, Out, error) {
		authorized := TokenInfoHasScope(sdkauth.TokenInfoFromContext(ctx), requiredScope)
		if !authorized && fallback != nil {
			authorized = fallback(ctx, requiredScope)
		}
		if !authorized {
			var zeroOut Out
			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{
						Text: fmt.Sprintf(
							"Permission Denied: Caller lacks required OAuth scope %q. "+
								"Upgrade permissions at the authorization portal or request this scope from your administrator.",
							requiredScope,
						),
					},
				},
				IsError: true,
			}, zeroOut, nil
		}
		return handler(ctx, req, args)
	}
}

// RequireAnyScope wraps a typed MCP tool handler so calls lacking every scope
// in requiredScopes (OR semantics) in go-sdk auth.TokenInfo return a structured
// Permission Denied tool error.
func RequireAnyScope[In, Out any](
	requiredScopes []string,
	handler func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error) {
	return RequireAnyScopeWithFallback(requiredScopes, nil, handler)
}

// RequireAnyScopeWithFallback behaves like RequireAnyScope and consults
// fallback (when non-nil) if go-sdk auth.TokenInfo is absent or does not grant
// any scope in requiredScopes.
func RequireAnyScopeWithFallback[In, Out any](
	requiredScopes []string,
	fallback func(ctx context.Context, requiredScopes []string) bool,
	handler func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error) {
	scopes := normalizeRequiredScopes(requiredScopes)
	return func(ctx context.Context, req *mcp.CallToolRequest, args In) (*mcp.CallToolResult, Out, error) {
		authorized := TokenInfoHasAnyScope(sdkauth.TokenInfoFromContext(ctx), scopes...)
		if !authorized && fallback != nil {
			authorized = fallback(ctx, slices.Clone(scopes))
		}
		if !authorized {
			var zeroOut Out
			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{Text: permissionDeniedScopeMessage(scopes)},
				},
				IsError: true,
			}, zeroOut, nil
		}
		return handler(ctx, req, args)
	}
}

func normalizeRequiredScopes(raw []string) []string {
	var scopes []string
	for _, s := range raw {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || slices.Contains(scopes, trimmed) {
			continue
		}
		scopes = append(scopes, trimmed)
	}
	return scopes
}

func permissionDeniedScopeMessage(scopes []string) string {
	switch len(scopes) {
	case 0:
		return "Permission Denied: Caller lacks required OAuth scope. " +
			"Upgrade permissions at the authorization portal or request this scope from your administrator."
	case 1:
		return fmt.Sprintf(
			"Permission Denied: Caller lacks required OAuth scope %q. "+
				"Upgrade permissions at the authorization portal or request this scope from your administrator.",
			scopes[0],
		)
	default:
		quoted := make([]string, len(scopes))
		for i, s := range scopes {
			quoted[i] = strconv.Quote(s)
		}
		return fmt.Sprintf(
			"Permission Denied: Caller lacks any required OAuth scope (%s). "+
				"Upgrade permissions at the authorization portal or request one of these scopes from your administrator.",
			strings.Join(quoted, ", "),
		)
	}
}

var defaultCIMDClient = sync.OnceValue(func() *http.Client {
	c := netsec.SafeHTTPClient()
	c.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errors.New("CIMD endpoint redirect blocked")
	}
	return c
})

// FetchCIMD resolves and validates an OAuth Client ID Metadata Document from
// an HTTPS URL. Per OAuth CIMD rules, URLs containing userinfo, fragments, or
// dot-segments are rejected, and HTTP redirects are refused so cross-origin
// redirects cannot spoof client metadata. When client is nil, a shared pooled
// netsec.SafeHTTPClient() instance is reused across calls.
func FetchCIMD(ctx context.Context, client *http.Client, metadataURL string) (ClientMetadata, error) {
	res, err := fetchCIMDWithHeaders(ctx, client, metadataURL, "")
	if err != nil {
		return ClientMetadata{}, err
	}
	return res.doc, nil
}

type cimdFetchResult struct {
	doc         ClientMetadata
	etag        string
	maxAgeSec   int64
	hasMaxAge   bool
	noCache     bool
	noStore     bool
	notModified bool
}

func fetchCIMDWithHeaders(ctx context.Context, client *http.Client, metadataURL, ifNoneMatch string) (cimdFetchResult, error) {
	if !isValidCIMDURL(metadataURL) {
		return cimdFetchResult{}, fmt.Errorf("invalid CIMD client_id URL %q", metadataURL)
	}
	httpClient := defaultCIMDClient()
	if client != nil {
		// Copy client struct to block HTTP redirects on CIMD resolution without
		// mutating the caller's *http.Client or rebuilding its Transport.
		copied := *client
		copied.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return errors.New("CIMD endpoint redirect blocked")
		}
		httpClient = &copied
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return cimdFetchResult{}, fmt.Errorf("creating CIMD request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return cimdFetchResult{}, fmt.Errorf("fetching CIMD metadata: %w", err)
	}
	defer resp.Body.Close()

	cc := parseCacheControl(resp.Header.Get("Cache-Control"))
	etag := strings.TrimSpace(resp.Header.Get("ETag"))

	if resp.StatusCode == http.StatusNotModified && ifNoneMatch != "" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return cimdFetchResult{
			etag:        etag,
			maxAgeSec:   cc.maxAgeSec,
			hasMaxAge:   cc.hasMaxAge,
			noCache:     cc.noCache,
			noStore:     cc.noStore,
			notModified: true,
		}, nil
	}

	if resp.StatusCode != http.StatusOK {
		return cimdFetchResult{}, fmt.Errorf("CIMD endpoint returned status %d", resp.StatusCode)
	}

	var doc ClientMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxCIMDResponseBytes)).Decode(&doc); err != nil {
		return cimdFetchResult{}, fmt.Errorf("decoding CIMD metadata: %w", err)
	}
	if doc.ClientID != metadataURL {
		return cimdFetchResult{}, fmt.Errorf("CIMD client_id %q does not match URL %q", doc.ClientID, metadataURL)
	}
	if len(doc.RedirectURIs) == 0 {
		return cimdFetchResult{}, errors.New("CIMD metadata declares no redirect_uris")
	}
	for _, uri := range doc.RedirectURIs {
		if !IsValidRedirectURIFormat(uri) {
			return cimdFetchResult{}, fmt.Errorf("CIMD metadata contains invalid redirect_uri %q", uri)
		}
	}
	return cimdFetchResult{
		doc:       doc,
		etag:      etag,
		maxAgeSec: cc.maxAgeSec,
		hasMaxAge: cc.hasMaxAge,
		noCache:   cc.noCache,
		noStore:   cc.noStore,
	}, nil
}

func isValidCIMDURL(raw string) bool {
	if raw == "" || strings.Contains(raw, "#") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !isValidHostHeader(parsed.Host) {
		return false
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return false
	}
	return !hasDotSegment(parsed.Path) && !hasDotSegment(parsed.RawPath)
}

func hasDotSegment(p string) bool {
	if p == "" {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// ClientAllowsRedirectURI reports whether any registered URI matches redirectURI
// using RFC 8252 loopback port-agnostic matching. The candidate redirectURI is
// validated and parsed once before iterating registered URIs.
func ClientAllowsRedirectURI(registered []string, redirectURI string) bool {
	actURL, ok := parseValidRedirectURI(redirectURI)
	if !ok {
		return false
	}
	actIsHTTPLoopback := strings.EqualFold(actURL.Scheme, "http") && isLoopbackHost(actURL.Hostname())
	for _, allowed := range registered {
		if allowed == redirectURI {
			return true
		}
		if !actIsHTTPLoopback {
			continue
		}
		expURL, ok := parseValidRedirectURI(allowed)
		if !ok {
			continue
		}
		if matchLoopbackURLs(expURL, actURL) {
			return true
		}
	}
	return false
}

// IsValidRedirectURIFormat reports whether rawURI is an acceptable OAuth 2.1
// redirect URI: HTTPS with a valid host, HTTP on a loopback host, or a
// reverse-DNS custom native-app scheme (RFC 8252 §7.1). Fragments, userinfo,
// dot-segments, and unsafe schemes are rejected.
func IsValidRedirectURIFormat(rawURI string) bool {
	_, ok := parseValidRedirectURI(rawURI)
	return ok
}

func parseValidRedirectURI(rawURI string) (*url.URL, bool) {
	if rawURI == "" || strings.Contains(rawURI, "#") {
		return nil, false
	}
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" || u.User != nil || u.Fragment != "" {
		return nil, false
	}
	if hasDotSegment(u.Path) || hasDotSegment(u.RawPath) {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return u, isValidHostHeader(u.Host)
	}
	if scheme == "http" {
		return u, isValidHostHeader(u.Host) && isLoopbackHost(u.Hostname())
	}
	// RFC 8252 §7.1 private-use URI scheme: reverse-DNS format with at least
	// one dot (e.g. "com.example.app:/callback"), rejecting javascript/data/file/ftp.
	return u, isReverseDNSScheme(scheme)
}

func isReverseDNSScheme(scheme string) bool {
	if !strings.Contains(scheme, ".") || strings.HasPrefix(scheme, ".") || strings.HasSuffix(scheme, ".") {
		return false
	}
	for i := range len(scheme) {
		c := scheme[i]
		valid := (c >= 'a' && c <= 'z') || (i > 0 && ((c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-'))
		if !valid {
			return false
		}
	}
	return true
}

// ValidateRedirectURI verifies redirect URIs with RFC 8252 §7.3 loopback port
// agnosticism strictly for http:// on localhost, 127.0.0.1, and ::1. Query
// strings, paths, and userinfo/fragment rules are enforced strictly.
func ValidateRedirectURI(expected, actual string) bool {
	expURL, ok := parseValidRedirectURI(expected)
	if !ok {
		return false
	}
	if expected == actual {
		return true
	}
	if !strings.EqualFold(expURL.Scheme, "http") || !isLoopbackHost(expURL.Hostname()) {
		return false
	}
	actURL, ok := parseValidRedirectURI(actual)
	if !ok {
		return false
	}
	return matchLoopbackURLs(expURL, actURL)
}

func matchLoopbackURLs(expURL, actURL *url.URL) bool {
	if !strings.EqualFold(expURL.Scheme, "http") || !strings.EqualFold(actURL.Scheme, "http") {
		return false
	}
	if !isLoopbackHost(expURL.Hostname()) || !isLoopbackHost(actURL.Hostname()) {
		return false
	}
	return expURL.Path == actURL.Path &&
		expURL.RawPath == actURL.RawPath &&
		expURL.RawQuery == actURL.RawQuery &&
		expURL.User == nil &&
		actURL.User == nil &&
		expURL.Fragment == "" &&
		actURL.Fragment == ""
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// RequestBaseURL derives scheme://host for absolute discovery and OAuth URLs
// without trusting unverified X-Forwarded-Host or X-Forwarded-Proto headers.
// If publicBaseURL is non-empty, it is returned (without trailing slash).
// Use RequestBaseURLWithProxyHops when running behind a trusted reverse proxy.
func RequestBaseURL(r *http.Request, publicBaseURL string) string {
	return RequestBaseURLWithProxyHops(r, publicBaseURL, 0)
}

// RequestBaseURLWithProxyHops derives scheme://host for absolute discovery and
// OAuth URLs. If publicBaseURL is non-empty, it is returned (without trailing
// slash). When trustedProxyHops > 0, X-Forwarded-Proto and the N-th rightmost
// X-Forwarded-Host entry are consulted after strict host syntax validation.
func RequestBaseURLWithProxyHops(r *http.Request, publicBaseURL string, trustedProxyHops int) string {
	if trimmed := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/"); trimmed != "" {
		return trimmed
	}
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	var host string
	if trustedProxyHops > 0 {
		if proto := rightmostProxyHeader(r.Header.Values("X-Forwarded-Proto"), trustedProxyHops); proto != "" {
			if strings.EqualFold(proto, "https") {
				scheme = "https"
			}
			if strings.EqualFold(proto, "http") {
				scheme = "http"
			}
		}
		if candidate := rightmostProxyHeader(r.Header.Values("X-Forwarded-Host"), trustedProxyHops); isValidHostHeader(candidate) {
			host = candidate
		}
	}
	if host == "" {
		if isValidHostHeader(r.Host) {
			host = strings.TrimSpace(r.Host)
		}
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func rightmostProxyHeader(values []string, trustedProxyHops int) string {
	var parts []string
	for _, hdr := range values {
		for part := range strings.SplitSeq(hdr, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
	}
	if len(parts) < trustedProxyHops {
		return ""
	}
	return parts[len(parts)-trustedProxyHops]
}

// isValidHostHeader verifies that raw is a valid HTTP host[:port] without
// path, query, fragment, userinfo, or control characters.
func isValidHostHeader(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return false
		}
	}
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
		host = h
	}
	if host == "" {
		return false
	}
	if strings.Contains(host, ":") {
		// Bare bracketed IPv6 literal without port (e.g. "[::1]")
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return net.ParseIP(host) != nil
		}
		return net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")) != nil
	}
	return true
}

// MatchesAnyResource reports whether audiences matches at least one resource
// URI in allowedResources per RFC 8707 using go-sdk/oauthex.MatchesResource.
func MatchesAnyResource(audiences []string, allowedResources ...string) bool {
	if len(audiences) == 0 {
		return false
	}
	for _, res := range allowedResources {
		if oauthex.MatchesResource(audiences, res) {
			return true
		}
	}
	return false
}
