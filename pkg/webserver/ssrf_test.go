package webserver

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/thetillhoff/webscan/v5/pkg/netguard"
)

func TestParseAllowedTarget(t *testing.T) {
	s := &Server{guard: netguard.New(false, nil), blockedDomains: []string{"cluster.local"}}
	for target, wantAllowed := range map[string]bool{
		"10.0.0.1":                    false,
		"10.0.0.1/":                   false,
		"169.254.169.254/latest":      false,
		"http://10.0.0.1:8080/x":      false,
		"[::ffff:10.0.0.1]":           false,
		"[::1]":                       false,
		"localhost/":                  false,
		"redis.webscan.cluster.local": false,
		"8.8.8.8/":                    true,
		"[2606:4700:4700::1111]":      true,
	} {
		_, err := s.parseAllowedTarget(context.Background(), target)
		if gotAllowed := err == nil; gotAllowed != wantAllowed {
			t.Errorf("parseAllowedTarget(%q) error = %v, want allowed=%v", target, err, wantAllowed)
		}
	}
}

func TestParseAllowedTarget_AllowPrivateKeepsBlocklist(t *testing.T) {
	s := &Server{guard: netguard.New(true, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})}
	if _, err := s.parseAllowedTarget(context.Background(), "192.168.1.1"); err != nil {
		t.Errorf("expected private target allowed, got %v", err)
	}
	if _, err := s.parseAllowedTarget(context.Background(), "10.1.2.3/"); err == nil {
		t.Error("expected blocklisted target refused")
	}
}

func TestGetRemoteIP(t *testing.T) {
	tests := []struct {
		name, peer, xff, want string
	}{
		{"public peer ignores header", "203.0.113.9:1234", "198.51.100.1", "203.0.113.9"},
		{"internal proxy: rightmost public hop", "10.0.0.2:1234", "1.2.3.4, 198.51.100.7", "198.51.100.7"},
		{"internal proxies at the right are skipped", "10.0.0.2:1234", "198.51.100.7, 10.0.0.3", "198.51.100.7"},
		{"no header falls back to peer", "10.0.0.2:1234", "", "10.0.0.2"},
		{"garbage hop falls back to peer", "10.0.0.2:1234", "1.2.3.4, nonsense", "10.0.0.2"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.peer
		r.Header.Set("X-Real-IP", "1.1.1.1")
		if tt.xff != "" {
			r.Header.Set("X-Forwarded-For", tt.xff)
		}
		if got := getRemoteIP(r); got != tt.want {
			t.Errorf("%s: getRemoteIP = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestClientKey(t *testing.T) {
	if got := clientKey("2001:db8:1:2:aaaa::1"); got != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 must group by /64, got %q", got)
	}
	if got := clientKey("::ffff:198.51.100.7"); got != "198.51.100.7" {
		t.Errorf("IPv4-mapped must unmap, got %q", got)
	}
}

func TestStreamLimiter(t *testing.T) {
	l := newStreamLimiter(2)
	if !l.acquire("198.51.100.7") || !l.acquire("198.51.100.7") {
		t.Fatal("expected two streams allowed")
	}
	if l.acquire("198.51.100.7") {
		t.Fatal("expected third stream refused")
	}
	if !l.acquire("198.51.100.8") {
		t.Fatal("expected another client allowed")
	}
	l.release("198.51.100.7")
	if !l.acquire("198.51.100.7") {
		t.Fatal("expected stream allowed after release")
	}
}

func TestValidJobID(t *testing.T) {
	if validJobID("1") || validJobID("jobs:next_id") {
		t.Error("expected non-UUID job ids refused")
	}
	if !validJobID("0b7c7c1e-4e8a-4a5f-9c1d-2f3e4d5c6b7a") {
		t.Error("expected UUID accepted")
	}
}
