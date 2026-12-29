// Package netsec provides zero-dependency HTTP network security primitives
// for production MCP servers: an SSRF-safe HTTP client dialer, right-to-left
// trusted-proxy client IP extraction, a bounded per-IP token-bucket rate
// limiter, and request body-size capping middleware.
package netsec

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

const (
	defaultClientTimeout = 5 * time.Second
	defaultDialTimeout   = 3 * time.Second
	defaultDialKeepAlive = 30 * time.Second
	defaultMaxRedirects  = 3
)

// blockedPrefixes lists IANA special-purpose IPv4 and IPv6 ranges not covered
// by Go's standard netip.Addr predicates (CGNAT, NAT64, 0.0.0.0/8, benchmark,
// documentation, discard, 6to4, and reserved/broadcast spaces).
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 Shared Address Space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved + 255.255.255.255/32
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 IPv4/IPv6 Translation (NAT64)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	netip.MustParsePrefix("2001::/23"),       // RFC 2928 IETF Protocol Assignments (incl. Teredo)
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("fc00::/7"),        // RFC 4193 Unique Local
	netip.MustParsePrefix("fe80::/10"),       // RFC 4291 Link-Local
	netip.MustParsePrefix("ff00::/8"),        // RFC 4291 Multicast
}

// SafeHTTPClientConfig customizes SafeHTTPClient timeouts and redirect limits.
type SafeHTTPClientConfig struct {
	Timeout      time.Duration
	DialTimeout  time.Duration
	MaxRedirects int
}

// SafeHTTPClientOption configures SafeHTTPClient.
type SafeHTTPClientOption func(*SafeHTTPClientConfig)

// WithTimeout overrides the overall HTTP request timeout (default 5s).
func WithTimeout(d time.Duration) SafeHTTPClientOption {
	return func(c *SafeHTTPClientConfig) {
		if d > 0 {
			c.Timeout = d
		}
	}
}

// WithDialTimeout overrides the TCP dial timeout (default 3s).
func WithDialTimeout(d time.Duration) SafeHTTPClientOption {
	return func(c *SafeHTTPClientConfig) {
		if d > 0 {
			c.DialTimeout = d
		}
	}
}

// WithMaxRedirects overrides the maximum HTTPS redirect hops (default 3).
func WithMaxRedirects(n int) SafeHTTPClientOption {
	return func(c *SafeHTTPClientConfig) {
		if n >= 0 {
			c.MaxRedirects = n
		}
	}
}

// SafeHTTPClient returns an HTTP client whose dialer blocks private, loopback,
// link-local, CGNAT, NAT64, multicast, unspecified, and IANA special-purpose
// IP addresses. Redirects are restricted to HTTPS and bounded to prevent SSRF
// redirect chains.
func SafeHTTPClient(opts ...SafeHTTPClientOption) *http.Client {
	cfg := SafeHTTPClientConfig{
		Timeout:      defaultClientTimeout,
		DialTimeout:  defaultDialTimeout,
		MaxRedirects: defaultMaxRedirects,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	tr := &http.Transport{
		DialContext:           SafeDialContext(cfg.DialTimeout),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout: cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", cfg.MaxRedirects)
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-HTTPS scheme %q blocked", req.URL.Scheme)
			}
			return nil
		},
		Transport: tr,
	}
}

// SafeDialContext returns a DialContext function backed by net.Dialer.Control
// that validates each dialed IP right before socket connect(), refusing
// connections to private, loopback, link-local, CGNAT, NAT64, multicast,
// unspecified, or IANA special-purpose ranges while preserving Go's RFC 6555
// Happy Eyeballs dual-stack fallback across public IPs.
//
// For hostnames returning mixed DNS records (for example, both a blocked
// private IP and a reachable public IP), blocked addresses are rejected
// individually pre-connect while connections to valid public addresses may
// still succeed via fallback.
func SafeDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return newControlledDialer(dialTimeout, IsBlockedAddr).DialContext
}

func newControlledDialer(dialTimeout time.Duration, isBlocked func(netip.Addr) bool) *net.Dialer {
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	return &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: defaultDialKeepAlive,
		Control: func(_, address string, _ syscall.RawConn) error {
			return checkDialAddress(address, isBlocked)
		},
	}
}

func checkDialAddress(address string, isBlocked func(netip.Addr) bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid IP address %q blocked by SSRF defense: %w", address, err)
	}
	if isBlocked(addr) {
		return fmt.Errorf("connection to private/loopback IP blocked by SSRF defense: %s", addr)
	}
	return nil
}

// IsBlockedIP reports whether ip falls into an internal, non-routable, or IANA
// special-purpose range (including CGNAT, NAT64, 0.0.0.0/8, and IPv4-mapped
// IPv6 addresses) that must be blocked by SSRF defenses.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr)
}

// IsBlockedAddr reports whether addr (including zoned IPv6 and IPv4-mapped IPv6
// forms) falls into an internal, non-routable, or IANA special-purpose range
// that must be blocked by SSRF defenses.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
