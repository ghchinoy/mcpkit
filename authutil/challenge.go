package authutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
)

const defaultUnavailableRetryAfter = 5 * time.Second

// ErrTemporarilyUnavailable signals that token verification could not complete
// due to a transient backend outage (for example, an unreachable database,
// revocation store, or IdP JWKS endpoint). RequireBearerTokenDynamic maps
// errors matching ErrTemporarilyUnavailable to HTTP 503 Service Unavailable
// with Retry-After rather than HTTP 401 so OAuth clients do not discard valid
// tokens during brief dependency outages.
var ErrTemporarilyUnavailable = errors.New("token verification temporarily unavailable")

// UnavailableError wraps a transient verification error with an optional
// RetryAfter duration for RequireBearerTokenDynamic.
type UnavailableError struct {
	RetryAfter time.Duration
	Err        error
}

// Error implements error.
func (e *UnavailableError) Error() string {
	if e == nil || e.Err == nil {
		return ErrTemporarilyUnavailable.Error()
	}
	return fmt.Sprintf("%s: %v", ErrTemporarilyUnavailable, e.Err)
}

// Unwrap returns the underlying cause error.
func (e *UnavailableError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is reports whether target matches ErrTemporarilyUnavailable.
func (e *UnavailableError) Is(target error) bool {
	return target == ErrTemporarilyUnavailable
}

// BearerChallenge describes parameters for an RFC 6750 / RFC 9728
// WWW-Authenticate: Bearer header.
type BearerChallenge struct {
	Realm               string
	Error               string
	ErrorDescription    string
	Scope               string
	ResourceMetadataURL string
}

// FormatBearerChallenge formats an RFC 6750 / RFC 9728 WWW-Authenticate Bearer
// challenge header value with safe RFC 9110 quoted-string escaping. Control
// characters (including CR and LF) are stripped so untrusted host or error
// values cannot inject HTTP response headers.
func FormatBearerChallenge(c BearerChallenge) string {
	var params []string
	if v := sanitizeChallengeValue(c.Realm); v != "" {
		params = append(params, "realm="+quoteChallengeValue(v))
	}
	if v := sanitizeChallengeValue(c.Error); v != "" {
		params = append(params, "error="+quoteChallengeValue(v))
	}
	if v := sanitizeChallengeValue(c.ErrorDescription); v != "" {
		params = append(params, "error_description="+quoteChallengeValue(v))
	}
	if v := sanitizeChallengeValue(c.Scope); v != "" {
		params = append(params, "scope="+quoteChallengeValue(v))
	}
	if v := sanitizeChallengeValue(c.ResourceMetadataURL); v != "" {
		params = append(params, "resource_metadata="+quoteChallengeValue(v))
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

// WriteBearerChallenge writes an HTTP authentication failure response with a
// safely formatted WWW-Authenticate Bearer header and Cache-Control: no-store.
func WriteBearerChallenge(w http.ResponseWriter, status int, c BearerChallenge, body string) {
	w.Header().Set("WWW-Authenticate", FormatBearerChallenge(c))
	w.Header().Set("Cache-Control", "no-store")
	if body == "" {
		body = http.StatusText(status)
	}
	http.Error(w, body, status)
}

// WriteOAuthError writes an RFC 6749 §5.2 JSON error response with
// Cache-Control: no-store and Pragma: no-cache headers.
func WriteOAuthError(w http.ResponseWriter, status int, errorCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	payload := struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description,omitempty"`
	}{
		Error:            errorCode,
		ErrorDescription: description,
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// DynamicBearerOptions configures RequireBearerTokenDynamic.
type DynamicBearerOptions struct {
	// ResourceMetadataURLFunc computes the RFC 9728 resource_metadata URL on
	// 401/403 responses without rebuilding or caching per-host middleware.
	// When nil, ResourceMetadataURL is used.
	ResourceMetadataURLFunc func(r *http.Request) string

	// ResourceMetadataURL is a static fallback used when
	// ResourceMetadataURLFunc is nil.
	ResourceMetadataURL string

	// Scopes specifies required scopes forwarded to go-sdk/auth.RequireBearerToken.
	Scopes []string

	// AllowMissingExpiration forwards to go-sdk/auth.RequireBearerTokenOptions.
	AllowMissingExpiration bool

	// ClockSkew forwards to go-sdk/auth.RequireBearerTokenOptions.
	ClockSkew time.Duration

	// DefaultRetryAfter specifies the Retry-After duration emitted on HTTP 503
	// when the verifier returns ErrTemporarilyUnavailable without an explicit
	// UnavailableError.RetryAfter (defaults to 5s).
	DefaultRetryAfter time.Duration
}

type unavailableContextKey struct{}

type unavailableCapture struct {
	triggered  bool
	retryAfter time.Duration
}

// RequireBearerTokenDynamic wraps go-sdk/auth.RequireBearerToken with dynamic
// per-request RFC 9728 resource_metadata URL injection (zero per-host mutex or
// middleware cache) and safe HTTP 503 + Retry-After translation whenever
// verifier returns an error matching ErrTemporarilyUnavailable.
//
// On valid tokens, go-sdk/auth populates auth.TokenInfoFromContext(ctx)
// natively with zero extra work on the happy path.
func RequireBearerTokenDynamic(verifier sdkauth.TokenVerifier, opts *DynamicBearerOptions) func(http.Handler) http.Handler {
	var cfg DynamicBearerOptions
	if opts != nil {
		cfg = *opts
	}
	defaultRetry := cfg.DefaultRetryAfter
	if defaultRetry <= 0 {
		defaultRetry = defaultUnavailableRetryAfter
	}

	wrappedVerifier := func(ctx context.Context, token string, req *http.Request) (*sdkauth.TokenInfo, error) {
		info, err := verifier(ctx, token, req)
		if err != nil && errors.Is(err, ErrTemporarilyUnavailable) {
			if capState, ok := ctx.Value(unavailableContextKey{}).(*unavailableCapture); ok && capState != nil {
				capState.triggered = true
				retryAfter := defaultRetry
				var unavailErr *UnavailableError
				if errors.As(err, &unavailErr) && unavailErr.RetryAfter > 0 {
					retryAfter = unavailErr.RetryAfter
				}
				capState.retryAfter = retryAfter
			}
		}
		return info, err
	}

	// Pass an empty ResourceMetadataURL to go-sdk/auth so a single middleware
	// instance serves all hosts; bearerResponseWriter injects the dynamic
	// resource_metadata parameter lazily on 401/403 responses only.
	sdkMW := sdkauth.RequireBearerToken(wrappedVerifier, &sdkauth.RequireBearerTokenOptions{
		Scopes:                 cfg.Scopes,
		AllowMissingExpiration: cfg.AllowMissingExpiration,
		ClockSkew:              cfg.ClockSkew,
	})

	return func(next http.Handler) http.Handler {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if bw, ok := w.(*bearerResponseWriter); ok {
				bw.passedAuth = true
			}
			next.ServeHTTP(w, r)
		})
		protected := sdkMW(inner)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capture := &unavailableCapture{}
			req := r.WithContext(context.WithValue(r.Context(), unavailableContextKey{}, capture))
			bw := &bearerResponseWriter{
				ResponseWriter: w,
				req:            r,
				capture:        capture,
				metaURLFunc:    cfg.ResourceMetadataURLFunc,
				staticMetaURL:  cfg.ResourceMetadataURL,
			}
			protected.ServeHTTP(bw, req)
		})
	}
}

type bearerResponseWriter struct {
	http.ResponseWriter
	req           *http.Request
	capture       *unavailableCapture
	metaURLFunc   func(r *http.Request) string
	staticMetaURL string
	passedAuth    bool
	wroteHeader   bool
	suppressBody  bool
}

func (w *bearerResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	if w.passedAuth {
		w.ResponseWriter.WriteHeader(code)
		return
	}

	if w.capture != nil && w.capture.triggered && code == http.StatusInternalServerError {
		w.Header().Del("WWW-Authenticate")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", retryAfterSeconds(w.capture.retryAfter))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.suppressBody = true
		w.ResponseWriter.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.ResponseWriter.Write([]byte("service temporarily unavailable\n"))
		return
	}

	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		w.injectResourceMetadata(code)
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *bearerResponseWriter) injectResourceMetadata(code int) {
	metaURL := w.staticMetaURL
	if w.metaURLFunc != nil {
		metaURL = w.metaURLFunc(w.req)
	}
	metaURL = sanitizeChallengeValue(metaURL)
	existing := strings.TrimSpace(w.Header().Get("WWW-Authenticate"))

	if metaURL == "" {
		if existing == "" && code == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		return
	}

	param := "resource_metadata=" + quoteChallengeValue(metaURL)
	if existing == "" {
		w.Header().Set("WWW-Authenticate", "Bearer "+param)
		return
	}
	if strings.Contains(existing, "resource_metadata=") {
		return
	}
	if strings.EqualFold(existing, "Bearer") {
		w.Header().Set("WWW-Authenticate", "Bearer "+param)
		return
	}
	w.Header().Set("WWW-Authenticate", existing+", "+param)
}

func (w *bearerResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.suppressBody {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

func (w *bearerResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *bearerResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func retryAfterSeconds(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}

func sanitizeChallengeValue(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := range len(trimmed) {
		c := trimmed[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

func quoteChallengeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}
