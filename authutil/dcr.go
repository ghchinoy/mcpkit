package authutil

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const (
	// DefaultMaxDCRRedirectURIs caps the redirect_uris array in public-client
	// RFC 7591 Dynamic Client Registration requests.
	DefaultMaxDCRRedirectURIs = 16
	// DefaultMaxDCRClientNameBytes caps client_name length in DCR requests.
	DefaultMaxDCRClientNameBytes = 256
)

// PublicClientRegistrationOptions configures ValidatePublicClientRegistration.
type PublicClientRegistrationOptions struct {
	// MaxRedirectURIs bounds the number of redirect_uris (defaults to 16).
	MaxRedirectURIs int
	// MaxClientNameBytes bounds client_name byte length (defaults to 256).
	MaxClientNameBytes int
	// AllowedGrantTypes restricts non-empty grant_types (defaults to
	// ["authorization_code"]).
	AllowedGrantTypes []string
	// AllowedResponseTypes restricts non-empty response_types (defaults to
	// ["code"]).
	AllowedResponseTypes []string
}

// ValidatePublicClientRegistration performs stateless RFC 7591 validation for
// OAuth 2.1 public clients (PKCE + token_endpoint_auth_method="none"). It
// enforces non-empty, bounded redirect_uris (validated via
// IsValidRedirectURIFormat), rejects confidential client authentication
// methods, and constrains grant_types and response_types to allowed sets.
// Client ID minting and persistence remain the caller's responsibility.
func ValidatePublicClientRegistration(meta *oauthex.ClientRegistrationMetadata, opts *PublicClientRegistrationOptions) error {
	if meta == nil {
		return errors.New("client registration metadata must not be nil")
	}

	maxRedirectURIs := DefaultMaxDCRRedirectURIs
	maxClientNameBytes := DefaultMaxDCRClientNameBytes
	allowedGrants := []string{"authorization_code"}
	allowedResponses := []string{"code"}
	if opts != nil {
		if opts.MaxRedirectURIs > 0 {
			maxRedirectURIs = opts.MaxRedirectURIs
		}
		if opts.MaxClientNameBytes > 0 {
			maxClientNameBytes = opts.MaxClientNameBytes
		}
		if len(opts.AllowedGrantTypes) > 0 {
			allowedGrants = opts.AllowedGrantTypes
		}
		if len(opts.AllowedResponseTypes) > 0 {
			allowedResponses = opts.AllowedResponseTypes
		}
	}

	if len(meta.RedirectURIs) == 0 {
		return errors.New("client registration requires at least one redirect_uri")
	}
	if len(meta.RedirectURIs) > maxRedirectURIs {
		return fmt.Errorf("client registration exceeds maximum %d redirect_uris", maxRedirectURIs)
	}
	for _, uri := range meta.RedirectURIs {
		if !IsValidRedirectURIFormat(uri) {
			return fmt.Errorf("invalid redirect_uri %q in client registration", uri)
		}
	}

	if len(meta.ClientName) > maxClientNameBytes {
		return fmt.Errorf("client_name exceeds maximum %d bytes", maxClientNameBytes)
	}
	if hasControlChar(meta.ClientName) {
		return errors.New("client_name contains invalid control characters")
	}

	authMethod := strings.TrimSpace(meta.TokenEndpointAuthMethod)
	if authMethod != "" && authMethod != "none" {
		return fmt.Errorf("unsupported token_endpoint_auth_method %q for public client: must be \"none\"", authMethod)
	}

	for _, grant := range meta.GrantTypes {
		if !slices.Contains(allowedGrants, grant) {
			return fmt.Errorf("unsupported grant_type %q in client registration", grant)
		}
	}
	for _, respType := range meta.ResponseTypes {
		if !slices.Contains(allowedResponses, respType) {
			return fmt.Errorf("unsupported response_type %q in client registration", respType)
		}
	}

	return nil
}

func hasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
