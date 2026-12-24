// Package authutil provides stateless OAuth 2.1 and MCP authorization helpers:
// generic per-tool RequireScope gating on go-sdk/auth, SSRF-safe Client ID
// Metadata Document (CIMD) resolution, RFC 8252 loopback redirect validation,
// RFC 8707 resource matching, and proxy-aware RequestBaseURL derivation.
package authutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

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

// FetchCIMD resolves and validates an OAuth Client ID Metadata Document from
// an HTTPS URL. When client is nil, netsec.SafeHTTPClient() is used to enforce
// SSRF protections.
func FetchCIMD(ctx context.Context, client *http.Client, metadataURL string) (ClientMetadata, error) {
	parsed, err := url.Parse(metadataURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Path == "" || parsed.Path == "/" {
		return ClientMetadata{}, fmt.Errorf("invalid CIMD client_id URL %q", metadataURL)
	}
	if client == nil {
		client = netsec.SafeHTTPClient()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return ClientMetadata{}, fmt.Errorf("creating CIMD request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return ClientMetadata{}, fmt.Errorf("fetching CIMD metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ClientMetadata{}, fmt.Errorf("CIMD endpoint returned status %d", resp.StatusCode)
	}

	var doc ClientMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxCIMDResponseBytes)).Decode(&doc); err != nil {
		return ClientMetadata{}, fmt.Errorf("decoding CIMD metadata: %w", err)
	}
	if doc.ClientID != metadataURL {
		return ClientMetadata{}, fmt.Errorf("CIMD client_id %q does not match URL %q", doc.ClientID, metadataURL)
	}
	if len(doc.RedirectURIs) == 0 {
		return ClientMetadata{}, errors.New("CIMD metadata declares no redirect_uris")
	}
	for _, uri := range doc.RedirectURIs {
		if !IsValidRedirectURIFormat(uri) {
			return ClientMetadata{}, fmt.Errorf("CIMD metadata contains invalid redirect_uri %q", uri)
		}
	}
	return doc, nil
}

// ClientAllowsRedirectURI reports whether any registered URI matches redirectURI
// using RFC 8252 loopback port-agnostic matching.
func ClientAllowsRedirectURI(registered []string, redirectURI string) bool {
	for _, allowed := range registered {
		if ValidateRedirectURI(allowed, redirectURI) {
			return true
		}
	}
	return false
}

// IsValidRedirectURIFormat reports whether rawURI is an acceptable OAuth 2.1
// redirect URI (HTTPS, loopback HTTP, or a non-script RFC 8252 custom scheme).
func IsValidRedirectURIFormat(rawURI string) bool {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return u.Host != ""
	}
	if scheme == "http" {
		return isLoopbackHost(u.Hostname())
	}
	return scheme != "javascript" && scheme != "data"
}

// ValidateRedirectURI verifies redirect URIs with RFC 8252 loopback port
// agnosticism for localhost, 127.0.0.1, and ::1.
func ValidateRedirectURI(expected, actual string) bool {
	if expected == actual {
		return true
	}
	expURL, err1 := url.Parse(expected)
	actURL, err2 := url.Parse(actual)
	if err1 != nil || err2 != nil {
		return false
	}
	if expURL.Scheme != actURL.Scheme {
		return false
	}
	if isLoopbackHost(expURL.Hostname()) && isLoopbackHost(actURL.Hostname()) {
		return expURL.Path == actURL.Path
	}
	return false
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// RequestBaseURL derives scheme://host for absolute discovery and OAuth URLs.
// If publicBaseURL is non-empty, it is returned (without trailing slash).
// Otherwise X-Forwarded-Proto and X-Forwarded-Host are honored when present.
func RequestBaseURL(r *http.Request, publicBaseURL string) string {
	if trimmed := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/"); trimmed != "" {
		return trimmed
	}
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host != "" {
		host, _, _ = strings.Cut(host, ",")
		host = strings.TrimSpace(host)
	}
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host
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
