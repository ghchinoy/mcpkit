// Package netsec provides zero-dependency HTTP network security primitives
// for production MCP servers: an SSRF-safe HTTP client dialer, right-to-left
// trusted-proxy client IP extraction, a bounded per-IP token-bucket rate
// limiter, and request body-size capping middleware.
package netsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

const (
	defaultClientTimeout = 5 * time.Second
	defaultDialTimeout   = 3 * time.Second
	defaultMaxRedirects  = 3
)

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
// link-local, multicast, and unspecified IP addresses. Redirects are restricted
// to HTTPS and bounded to prevent SSRF redirect chains.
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
		Transport: &http.Transport{
			DialContext: SafeDialContext(cfg.DialTimeout),
		},
	}
}

// SafeDialContext returns a DialContext function that resolves hostnames and
// refuses connections when any resolved IP is private, loopback, link-local,
// multicast, or unspecified.
func SafeDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}

		for _, ip := range ips {
			if IsBlockedIP(ip) {
				return nil, fmt.Errorf("connection to private/loopback IP blocked by SSRF defense: %s", ip)
			}
		}

		dialer := net.Dialer{Timeout: dialTimeout}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("dialer returned nil connection")
		}
		return conn, nil
	}
}

// IsBlockedIP reports whether ip falls into an internal or non-routable range
// that must be blocked by SSRF defenses.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}
