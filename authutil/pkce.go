package authutil

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// MinPKCEVerifierLen is the minimum RFC 7636 §4.1 code_verifier length.
	MinPKCEVerifierLen = 43
	// MaxPKCEVerifierLen is the maximum RFC 7636 §4.1 code_verifier length.
	MaxPKCEVerifierLen = 128
	// PKCES256ChallengeLen is the exact length of an unpadded base64url-encoded
	// SHA-256 PKCE code_challenge (32 bytes -> 43 characters).
	PKCES256ChallengeLen = 43
)

// AuthorizeRequest holds validated stateless parameters from an OAuth 2.1
// authorization endpoint query (RFC 6749, RFC 7636 PKCE S256, RFC 8707).
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Scope               string
}

// IsValidPKCEChallenge reports whether challenge is a well-formed RFC 7636
// S256 code_challenge: exactly 43 unpadded base64url characters ([A-Za-z0-9-_]).
func IsValidPKCEChallenge(challenge string) bool {
	if len(challenge) != PKCES256ChallengeLen {
		return false
	}
	for i := range len(challenge) {
		if !isBase64URLChar(challenge[i]) {
			return false
		}
	}
	return true
}

// IsValidPKCEVerifier reports whether verifier satisfies RFC 7636 §4.1:
// 43 to 128 unreserved ASCII characters ([A-Za-z0-9-._~]).
func IsValidPKCEVerifier(verifier string) bool {
	if len(verifier) < MinPKCEVerifierLen || len(verifier) > MaxPKCEVerifierLen {
		return false
	}
	for i := range len(verifier) {
		if !isPKCEUnreservedChar(verifier[i]) {
			return false
		}
	}
	return true
}

// VerifyPKCEVerifier verifies verifier against expectedChallenge using RFC 7636
// S256 (BASE64URL-ENCODE(SHA256(ASCII(verifier)))) with constant-time equality.
// Both verifier and expectedChallenge must pass strict RFC 7636 format checks.
func VerifyPKCEVerifier(verifier, expectedChallenge string) bool {
	if !IsValidPKCEVerifier(verifier) || !IsValidPKCEChallenge(expectedChallenge) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

// ParseAuthorizeRequest validates the stateless OAuth 2.1 query parameters of
// an /authorize request. It enforces response_type=code (when provided),
// non-empty client_id, valid redirect_uri format, and PKCE S256 challenge
// syntax. Callers remain responsible for client lookup, registered redirect_uri
// matching (ClientAllowsRedirectURI), resource validation (MatchesAnyResource),
// user authentication, and consent.
func ParseAuthorizeRequest(values url.Values) (AuthorizeRequest, error) {
	if values == nil {
		return AuthorizeRequest{}, errors.New("missing OAuth authorize query parameters")
	}
	responseType := strings.TrimSpace(values.Get("response_type"))
	if responseType != "" && responseType != "code" {
		return AuthorizeRequest{}, fmt.Errorf("unsupported response_type %q: must be \"code\"", responseType)
	}

	req := AuthorizeRequest{
		ClientID:            strings.TrimSpace(values.Get("client_id")),
		RedirectURI:         strings.TrimSpace(values.Get("redirect_uri")),
		State:               values.Get("state"),
		CodeChallenge:       strings.TrimSpace(values.Get("code_challenge")),
		CodeChallengeMethod: strings.TrimSpace(values.Get("code_challenge_method")),
		Resource:            strings.TrimSpace(values.Get("resource")),
		Scope:               strings.TrimSpace(values.Get("scope")),
	}

	if req.ClientID == "" {
		return AuthorizeRequest{}, errors.New("missing required OAuth parameter client_id")
	}
	if req.RedirectURI == "" {
		return AuthorizeRequest{}, errors.New("missing required OAuth parameter redirect_uri")
	}
	if !IsValidRedirectURIFormat(req.RedirectURI) {
		return AuthorizeRequest{}, fmt.Errorf("invalid redirect_uri %q", req.RedirectURI)
	}
	if req.CodeChallengeMethod != "S256" {
		return AuthorizeRequest{}, errors.New("OAuth 2.1 requires code_challenge_method=S256")
	}
	if !IsValidPKCEChallenge(req.CodeChallenge) {
		return AuthorizeRequest{}, errors.New("invalid PKCE S256 code_challenge")
	}
	return req, nil
}

// BuildAuthorizationRedirect constructs an RFC 9207 issuer-bound authorization
// redirect URL by appending code, iss, and optional state query parameters to
// redirectURI. redirectURI must pass IsValidRedirectURIFormat, and both code
// and issuer must be non-empty.
func BuildAuthorizationRedirect(redirectURI, code, state, issuer string) (string, error) {
	if !IsValidRedirectURIFormat(redirectURI) {
		return "", fmt.Errorf("invalid redirect_uri %q", redirectURI)
	}
	if strings.TrimSpace(code) == "" {
		return "", errors.New("authorization code must not be empty")
	}
	if strings.TrimSpace(issuer) == "" {
		return "", errors.New("issuer must not be empty")
	}
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return "", fmt.Errorf("parsing redirect_uri %q: %w", redirectURI, err)
	}
	params := parsed.Query()
	params.Set("code", code)
	params.Set("iss", issuer)
	if state != "" {
		params.Set("state", state)
	}
	parsed.RawQuery = params.Encode()
	return parsed.String(), nil
}

func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_'
}

func isPKCEUnreservedChar(c byte) bool {
	return isBase64URLChar(c) || c == '.' || c == '~'
}
