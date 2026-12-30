package authutil

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ghchinoy/mcpkit/netsec"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
)

const defaultStaticBearerUserID = "static-bearer"

var (
	// ErrEmptyStaticToken is returned when a static bearer verifier is
	// constructed with an empty or whitespace-only token.
	ErrEmptyStaticToken = errors.New("static bearer token must not be empty")

	// ErrInsecureNonLoopbackBind is returned when StaticBearerMiddleware is
	// configured with an empty token on a non-loopback bind address.
	ErrInsecureNonLoopbackBind = errors.New("non-loopback bind address requires a static bearer token")
)

// StaticBearerOptions configures NewStaticBearerVerifier and
// StaticBearerMiddleware.
type StaticBearerOptions struct {
	// UserID populates go-sdk auth.TokenInfo.UserID for telemetry and audit
	// logging (defaults to "static-bearer").
	UserID string

	// ClientID optionally populates go-sdk auth.TokenInfo.Extra["client_id"].
	ClientID string

	// Scopes populates go-sdk auth.TokenInfo.Scopes (defaults to []string{"*"}
	// so RequireScope and RequireAnyScope treat static operator tokens as full
	// access unless restricted explicitly).
	Scopes []string
}

// NewStaticBearerVerifier returns a go-sdk auth.TokenVerifier that validates
// incoming Authorization: Bearer tokens against token in constant time (by
// comparing SHA-256 digests so token length is not leaked via timing).
func NewStaticBearerVerifier(token string, opts *StaticBearerOptions) (sdkauth.TokenVerifier, error) {
	if strings.TrimSpace(token) == "" {
		return nil, ErrEmptyStaticToken
	}

	userID := defaultStaticBearerUserID
	var clientID string
	scopes := []string{"*"}
	if opts != nil {
		if trimmed := strings.TrimSpace(opts.UserID); trimmed != "" {
			userID = trimmed
		}
		clientID = strings.TrimSpace(opts.ClientID)
		if len(opts.Scopes) > 0 {
			scopes = normalizeRequiredScopes(opts.Scopes)
		}
	}

	expectedDigest := sha256.Sum256([]byte(token))

	return func(_ context.Context, candidate string, _ *http.Request) (*sdkauth.TokenInfo, error) {
		gotDigest := sha256.Sum256([]byte(candidate))
		if subtle.ConstantTimeCompare(gotDigest[:], expectedDigest[:]) != 1 {
			return nil, fmt.Errorf("%w: static bearer token mismatch", sdkauth.ErrInvalidToken)
		}
		info := &sdkauth.TokenInfo{
			UserID:     userID,
			Scopes:     slices.Clone(scopes),
			Expiration: time.Now().Add(time.Hour),
		}
		if clientID != "" {
			info.Extra = map[string]any{"client_id": clientID}
		}
		return info, nil
	}, nil
}

// StaticBearerMiddleware builds a fail-closed HTTP middleware for self-hosted
// or local-first MCP servers.
//
// When token is non-empty, every request must carry a matching Authorization:
// Bearer token verified in constant time via go-sdk auth.RequireBearerToken
// (returning 401 with WWW-Authenticate: Bearer on failure and populating
// auth.TokenInfoFromContext on success).
//
// When token is empty, StaticBearerMiddleware fails closed with
// ErrInsecureNonLoopbackBind unless netsec.IsLoopbackBind(bindAddr) is true,
// in which case it returns a passthrough middleware for local-only development.
func StaticBearerMiddleware(bindAddr, token string, opts *StaticBearerOptions) (func(http.Handler) http.Handler, error) {
	if strings.TrimSpace(token) == "" {
		if !netsec.IsLoopbackBind(bindAddr) {
			return nil, fmt.Errorf("%w: %q", ErrInsecureNonLoopbackBind, bindAddr)
		}
		return func(next http.Handler) http.Handler { return next }, nil
	}

	verifier, err := NewStaticBearerVerifier(token, opts)
	if err != nil {
		return nil, err
	}
	bearerMW := sdkauth.RequireBearerToken(verifier, nil)
	return func(next http.Handler) http.Handler {
		protected := bearerMW(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protected.ServeHTTP(&wwwAuthResponseWriter{ResponseWriter: w}, r)
		})
	}, nil
}

type wwwAuthResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *wwwAuthResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *wwwAuthResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *wwwAuthResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *wwwAuthResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
