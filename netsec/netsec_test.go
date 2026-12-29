package netsec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"100.64.0.1", true},         // RFC 6598 CGNAT
		{"100.127.255.254", true},    // RFC 6598 CGNAT upper bound
		{"192.0.2.1", true},          // TEST-NET-1
		{"198.18.0.1", true},         // Benchmarking
		{"240.0.0.1", true},          // Reserved
		{"255.255.255.255", true},    // Broadcast
		{"::ffff:100.64.0.1", true},  // IPv4-mapped IPv6 CGNAT
		{"::ffff:127.0.0.1", true},   // IPv4-mapped IPv6 loopback
		{"64:ff9b::8.8.8.8", true},   // NAT64 well-known prefix
		{"100::1", true},             // Discard-only
		{"2001:db8::1", true},        // Documentation
		{"fc00::1", true},            // ULA
		{"8.8.8.8", false},           // Public IPv4
		{"1.1.1.1", false},           // Public IPv4
		{"2606:4700:4700::1", false}, // Public IPv6
	}

	for _, tc := range tests {
		ip := net.ParseIP(tc.raw)
		if got := IsBlockedIP(ip); got != tc.want {
			t.Errorf("IsBlockedIP(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	if !IsBlockedIP(nil) {
		t.Error("IsBlockedIP(nil) = false, want true")
	}
}

func TestSafeHTTPClient_BlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := SafeHTTPClient(WithTimeout(2*time.Second), WithDialTimeout(time.Second))
	tr, ok := client.Transport.(*http.Transport)
	if !ok || !tr.ForceAttemptHTTP2 || tr.IdleConnTimeout == 0 {
		t.Fatalf("SafeHTTPClient Transport = %#v, want HTTP/2 enabled and positive IdleConnTimeout", client.Transport)
	}
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("SafeHTTPClient.Get(%q) succeeded, want SSRF loopback block", srv.URL)
	}
	if !strings.Contains(err.Error(), "SSRF") {
		t.Errorf("SafeHTTPClient.Get(%q) error = %q, want substring %q", srv.URL, err.Error(), "SSRF")
	}

	// Verify dual-stack "localhost" (typically resolving to both ::1 and 127.0.0.1)
	// is blocked on every candidate IP by net.Dialer.Control.
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) err = %v", srv.Listener.Addr().String(), err)
	}
	localhostURL := "http://localhost:" + port
	resp, err = client.Get(localhostURL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("SafeHTTPClient.Get(%q) succeeded, want SSRF loopback block", localhostURL)
	}
	if !strings.Contains(err.Error(), "SSRF") {
		t.Errorf("SafeHTTPClient.Get(%q) error = %q, want substring %q", localhostURL, err.Error(), "SSRF")
	}
}

func TestIsBlockedAddr_ZonedAndInvalid(t *testing.T) {
	if !IsBlockedAddr(netip.Addr{}) {
		t.Error("IsBlockedAddr(zero) = false, want true")
	}

	tests := []struct {
		raw  string
		want bool
	}{
		{"fe80::1%en0", true},
		{"64:ff9b::127.0.0.1%lo0", true},
		{"64:ff9b:1::1%eth0", true},
		{"::ffff:169.254.169.254", true},
		{"2002:7f00:0001::1", true},
		{"93.184.216.34", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range tests {
		addr, err := netip.ParseAddr(tc.raw)
		if err != nil {
			t.Fatalf("netip.ParseAddr(%q) err = %v", tc.raw, err)
		}
		if got := IsBlockedAddr(addr); got != tc.want {
			t.Errorf("IsBlockedAddr(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestCheckDialAddress_ControlValidation(t *testing.T) {
	tests := []struct {
		name    string
		address string
		wantErr bool
	}{
		{name: "loopback_ipv4", address: "127.0.0.1:443", wantErr: true},
		{name: "loopback_ipv6", address: "[::1]:443", wantErr: true},
		{name: "metadata_ip", address: "169.254.169.254:80", wantErr: true},
		{name: "zoned_nat64", address: "[64:ff9b::10.0.0.1%en0]:443", wantErr: true},
		{name: "non_ip_host", address: "not-an-ip:443", wantErr: true},
		{name: "public_ipv4", address: "93.184.216.34:443", wantErr: false},
		{name: "public_ipv6", address: "[2606:4700:4700::1111]:443", wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDialAddress(tc.address, IsBlockedAddr)
			if (err != nil) != tc.wantErr {
				t.Errorf("checkDialAddress(%q) err = %v, wantErr %v", tc.address, err, tc.wantErr)
			}
		})
	}
}

func TestControlledDialer_MultiIPFallbackAcrossBlockedFirstCandidate(t *testing.T) {
	// Start a real IPv4 listener on 127.0.0.1 so the test stays 100% offline.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(tcp4, 127.0.0.1:0) err = %v", err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) err = %v", ln.Addr().String(), err)
	}

	// Simulate dual-stack resolution ("localhost" -> [::1, 127.0.0.1]) where the
	// policy blocks IPv6 ::1 and permits IPv4 127.0.0.1. net.Dialer.Control must
	// reject ::1 and transparently fall back to 127.0.0.1.
	var checkedMu sync.Mutex
	var checked []netip.Addr
	dialer := newControlledDialer(2*time.Second, func(addr netip.Addr) bool {
		checkedMu.Lock()
		checked = append(checked, addr)
		checkedMu.Unlock()
		return addr.Is6()
	})

	conn, err := dialer.DialContext(t.Context(), "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatalf("dialer.DialContext(localhost:%s) err = %v, want fallback to IPv4 listener", port, err)
	}
	_ = conn.Close()

	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("listener did not accept fallback IPv4 connection within 1s")
	}

	checkedMu.Lock()
	checkedCount := len(checked)
	checkedMu.Unlock()
	if checkedCount == 0 {
		t.Fatal("Control callback was never invoked")
	}
}

func TestSafeDialContext_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	dial := SafeDialContext(time.Second)
	conn, err := dial(ctx, "tcp", "93.184.216.34:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("SafeDialContext(canceled ctx) succeeded, want context.Canceled error")
	}
}

func TestParseTrustedProxyHops(t *testing.T) {
	tests := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{"", 0, false},
		{"0", 0, false},
		{"1", 1, false},
		{" 2 ", 2, false},
		{"-1", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range tests {
		got, err := ParseTrustedProxyHops(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseTrustedProxyHops(%q) err = %v, wantErr %v", tc.raw, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseTrustedProxyHops(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestClientIP_TrustedProxyHops(t *testing.T) {
	tests := []struct {
		name       string
		hops       int
		xff        []string
		remoteAddr string
		want       string
	}{
		{
			name:       "zero hops ignores XFF",
			hops:       0,
			xff:        []string{"203.0.113.9"},
			remoteAddr: "198.51.100.7:44321",
			want:       "198.51.100.7",
		},
		{
			name:       "one hop picks rightmost ignoring spoofed left",
			hops:       1,
			xff:        []string{"1.2.3.4, 203.0.113.10"},
			remoteAddr: "10.0.0.1:1234",
			want:       "203.0.113.10",
		},
		{
			name:       "two hops picks second from right across multiple headers",
			hops:       2,
			xff:        []string{"9.9.9.9", "203.0.113.42, 198.51.100.2"},
			remoteAddr: "10.0.0.1:1234",
			want:       "203.0.113.42",
		},
		{
			name:       "invalid XFF candidate falls back to RemoteAddr",
			hops:       1,
			xff:        []string{"not-an-ip"},
			remoteAddr: "198.51.100.8:5555",
			want:       "198.51.100.8",
		},
		{
			name:       "short XFF falls back to RemoteAddr",
			hops:       3,
			xff:        []string{"203.0.113.1, 203.0.113.2"},
			remoteAddr: "[2001:db8::1]:8443",
			want:       "2001:db8::1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, h := range tc.xff {
				req.Header.Add("X-Forwarded-For", h)
			}
			if got := ClientIP(req, tc.hops); got != tc.want {
				t.Errorf("ClientIP(hops=%d) = %q, want %q", tc.hops, got, tc.want)
			}
		})
	}
}

func TestIPRateLimiter_IPv6AggregationAndOverflowGuard(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	lim := NewIPRateLimiter(0.001, 2, 2)
	lim.now = func() time.Time { return now }

	// Two distinct /128 addresses within the same /64 must share one bucket.
	if !lim.Allow("2606:4700:4700::1") || !lim.Allow("2606:4700:4700::2") {
		t.Fatal("IPRateLimiter.Allow(same /64) rejected within burst of 2")
	}
	if lim.Allow("2606:4700:4700::3") {
		t.Error("IPRateLimiter.Allow(3rd /128 in same /64) = true, want false (/64 aggregation)")
	}

	// Fill capacity with a second active key, then verify flood IPs hit the shared
	// overflow bucket instead of evicting active keys or gaining unlimited bursts.
	if !lim.Allow("8.8.8.8") {
		t.Fatal("IPRateLimiter.Allow(8.8.8.8) = false, want true")
	}
	if !lim.Allow("1.1.1.1") || !lim.Allow("1.0.0.1") {
		t.Fatal("IPRateLimiter.Allow(overflow burst) rejected within burst of 2")
	}
	if lim.Allow("9.9.9.9") {
		t.Error("IPRateLimiter.Allow(overflow exhausted) = true, want false")
	}
	if len(lim.buckets) != 2 {
		t.Errorf("IPRateLimiter bucket count = %d, want 2", len(lim.buckets))
	}

	// Advance past staleAge so O(1) tail eviction reclaims stale entries.
	now = now.Add(DefaultStaleBucketAge + time.Second)
	if !lim.Allow("9.9.9.9") {
		t.Error("IPRateLimiter.Allow(9.9.9.9 after staleAge) = false, want true")
	}
	if len(lim.buckets) != 2 {
		t.Errorf("IPRateLimiter bucket count after stale eviction = %d, want 2", len(lim.buckets))
	}
}

func TestIPRateLimiter_Middleware(t *testing.T) {
	var logBuf bytes.Buffer
	oldDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(oldDefault) })

	mw := NewIPRateLimiter(0.01, 1, 16).Middleware("dcr", 60, WithTrustedProxyHops(1))
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodPost, "/api/oauth/register", nil)
	req1.Header.Set("X-Forwarded-For", "8.8.8.8")
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("IPRateLimiter.Middleware first request status = %d, want 200", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/oauth/register", nil)
	req2.Header.Set("X-Forwarded-For", "8.8.8.8")
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("IPRateLimiter.Middleware second request status = %d, want 429", rr2.Code)
	}
	if got := rr2.Header().Get("Retry-After"); got != "60" {
		t.Errorf("IPRateLimiter.Middleware Retry-After = %q, want %q", got, "60")
	}

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &rec); err != nil {
		t.Fatalf("unmarshaling rate_limited log failed: %v", err)
	}
	if rec["event"] != "rate_limited" || rec["bucket"] != "dcr" || rec["remoteIP"] != "8.8.8.8" {
		t.Errorf("IPRateLimiter.Middleware log record = %v, want event=rate_limited bucket=dcr remoteIP=8.8.8.8", rec)
	}
}

func TestMaxBodyBytes(t *testing.T) {
	handler := MaxBodyBytes(8)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("0123456789abcdef"))
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("MaxBodyBytes(8) status = %d, want 413", rr.Code)
	}
}
