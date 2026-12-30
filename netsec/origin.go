package netsec

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const defaultCORSMaxAgeSeconds = 300

var (
	defaultCORSAllowHeaders = []string{
		"Accept",
		"Authorization",
		"Content-Type",
		"Last-Event-ID",
		"MCP-Protocol-Version",
		"Mcp-Session-Id",
	}
	defaultCORSExposeHeaders = []string{
		"MCP-Protocol-Version",
		"Mcp-Session-Id",
	}
)

// IsLoopbackBind reports whether addr binds strictly to a loopback host
// (localhost, 127.0.0.0/8, ::1, or IPv4-mapped loopback). Wildcard binds
// (":8080", "0.0.0.0:8080", "[::]:8080"), empty strings, non-loopback hosts,
// and malformed addresses return false (fail closed).
func IsLoopbackBind(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		if h == "" || p == "" {
			return false
		}
		host = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	return isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.WithZone("")
	return addr.IsLoopback() || (addr.Is4In6() && addr.Unmap().IsLoopback())
}

// OriginPolicyOptions configures NewOriginPolicy.
type OriginPolicyOptions struct {
	// AllowedOrigins lists exact allowed browser origins in
	// scheme://host[:port] form (no wildcard "*", path, query, fragment, or
	// userinfo).
	AllowedOrigins []string

	// AllowLoopback permits http:// and https:// loopback origins (localhost,
	// 127.0.0.1, [::1] on any port). Useful for local development with browser
	// tools such as MCP Inspector.
	AllowLoopback bool

	// AllowCredentials sets Access-Control-Allow-Credentials: true for allowed
	// origins when true. Disabled by default.
	AllowCredentials bool

	// ExtraAllowHeaders appends additional header names to the default MCP
	// Access-Control-Allow-Headers list.
	ExtraAllowHeaders []string

	// ExtraExposeHeaders appends additional header names to the default MCP
	// Access-Control-Expose-Headers list.
	ExtraExposeHeaders []string

	// MaxAgeSeconds configures Access-Control-Max-Age for preflight responses
	// (defaults to 300 when <= 0).
	MaxAgeSeconds int

	// OnRejected is an optional hook invoked when a request's Origin header is
	// rejected with 403 Forbidden.
	OnRejected func(r *http.Request, origin string)
}

// OriginPolicy enforces an exact-match browser Origin allowlist and emits
// MCP-aware CORS headers and 204 preflight responses for allowed origins.
//
// Requests without an Origin header (CLI tools, curl, service-to-service
// callers) pass through untouched. Requests carrying a disallowed Origin are
// rejected with 403 Forbidden to defend against browser CSRF and DNS rebinding.
//
// Note on http.NewCrossOriginProtection: Go's CrossOriginProtection rejects
// cross-origin browser POST requests with 403 unless each origin is also
// registered via AddTrustedOrigin. On endpoints that serve cross-origin browser
// MCP clients (such as MCP Inspector), use OriginPolicy in place of
// CrossOriginProtection, or register the same allowlist on both.
type OriginPolicy struct {
	allowedOrigins   map[string]struct{}
	allowLoopback    bool
	allowCredentials bool
	allowMethods     string
	allowHeaders     string
	exposeHeaders    string
	maxAge           string
	onRejected       func(r *http.Request, origin string)
}

// NewOriginPolicy constructs a validated OriginPolicy from opts. It returns an
// error if any entry in opts.AllowedOrigins is "*" or fails strict
// scheme://host[:port] validation.
func NewOriginPolicy(opts OriginPolicyOptions) (*OriginPolicy, error) {
	allowed := make(map[string]struct{}, len(opts.AllowedOrigins))
	for _, raw := range opts.AllowedOrigins {
		origin := strings.TrimSpace(raw)
		if origin == "" {
			continue
		}
		if origin == "*" {
			return nil, errors.New(`origin allowlist must not contain wildcard "*"`)
		}
		norm, err := normalizeOrigin(origin)
		if err != nil {
			return nil, fmt.Errorf("invalid origin %q: %w", origin, err)
		}
		allowed[norm] = struct{}{}
	}

	maxAge := opts.MaxAgeSeconds
	if maxAge <= 0 {
		maxAge = defaultCORSMaxAgeSeconds
	}

	return &OriginPolicy{
		allowedOrigins:   allowed,
		allowLoopback:    opts.AllowLoopback,
		allowCredentials: opts.AllowCredentials,
		allowMethods:     "GET, POST, DELETE, OPTIONS",
		allowHeaders:     mergeHeaderList(defaultCORSAllowHeaders, opts.ExtraAllowHeaders),
		exposeHeaders:    mergeHeaderList(defaultCORSExposeHeaders, opts.ExtraExposeHeaders),
		maxAge:           strconv.Itoa(maxAge),
		onRejected:       opts.OnRejected,
	}, nil
}

// IsAllowed reports whether origin is permitted by this policy.
func (p *OriginPolicy) IsAllowed(origin string) bool {
	if p == nil {
		return false
	}
	norm, err := normalizeOrigin(strings.TrimSpace(origin))
	if err != nil {
		return false
	}
	if _, ok := p.allowedOrigins[norm]; ok {
		return true
	}
	if p.allowLoopback {
		u, err := url.Parse(norm)
		if err == nil && isLoopbackHost(u.Hostname()) {
			return true
		}
	}
	return false
}

// Middleware wraps next with strict Origin allowlist enforcement and CORS
// preflight handling.
func (p *OriginPolicy) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		if !p.IsAllowed(origin) {
			if p != nil && p.onRejected != nil {
				p.onRejected(r, origin)
			}
			http.Error(w, "forbidden: origin not allowed", http.StatusForbidden)
			return
		}

		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Origin", origin)
		if p.allowCredentials {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Access-Control-Allow-Methods", p.allowMethods)
		w.Header().Set("Access-Control-Allow-Headers", p.allowHeaders)
		w.Header().Set("Access-Control-Expose-Headers", p.exposeHeaders)
		w.Header().Set("Access-Control-Max-Age", p.maxAge)

		if r.Method == http.MethodOptions {
			w.Header().Add("Vary", "Access-Control-Request-Method")
			w.Header().Add("Vary", "Access-Control-Request-Headers")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func normalizeOrigin(raw string) (string, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", errors.New("origin must not be empty or contain whitespace")
	}
	if strings.Contains(raw, "#") || strings.Contains(raw, "?") {
		return "", errors.New("origin must not contain query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("origin scheme must be http or https")
	}
	if u.User != nil || u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("origin must be exact scheme://host[:port]")
	}
	if strings.ContainsAny(u.Host, "*\\/@") {
		return "", errors.New("origin host contains invalid or wildcard characters")
	}
	if u.Hostname() == "" {
		return "", errors.New("origin host must not be empty")
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func mergeHeaderList(base, extra []string) string {
	merged := slices.Clone(base)
	for _, h := range extra {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		exists := false
		for _, existing := range merged {
			if strings.EqualFold(existing, trimmed) {
				exists = true
				break
			}
		}
		if !exists {
			merged = append(merged, trimmed)
		}
	}
	return strings.Join(merged, ", ")
}
