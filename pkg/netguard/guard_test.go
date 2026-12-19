package netguard

import (
	"net"
	"net/netip"
	"testing"
)

func TestIsPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::1": true,
		"127.0.0.1": false, "0.0.0.0": false, "10.0.0.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "198.18.0.1": false, "240.0.0.1": false, "192.0.0.1": false, "fec0::1": false, "64:ff9b::7f00:1": false, "64:ff9b::5db8:d822": false, "2001::1": false, "2001:db8::1": false, "::ffff:7f00:1": false, "::7f00:1": false, "100::1": false, "0.1.2.3": false, "2002:7f00:1::1": false, "224.0.0.1": false, "::1": false, "::": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "fd00::1": false,
	} {
		if got := IsPublic(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestGuardAllowed(t *testing.T) {
	var nilGuard *Guard
	if !nilGuard.Allowed(net.ParseIP("10.0.0.1")) {
		t.Error("nil guard must allow every address")
	}

	if PublicOnly.Allowed(net.ParseIP("10.0.0.1")) || !PublicOnly.Allowed(net.ParseIP("8.8.8.8")) {
		t.Error("PublicOnly must allow only public addresses")
	}

	g := New(true, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if g.Allowed(net.ParseIP("10.1.2.3")) || g.Allowed(net.ParseIP("::ffff:10.1.2.3")) {
		t.Error("blocklisted prefix must be refused, also as IPv4-mapped IPv6")
	}
	if !g.Allowed(net.ParseIP("192.168.1.1")) {
		t.Error("allowPrivate must allow a private address outside the blocklist")
	}
}

func TestGuardControl(t *testing.T) {
	if err := PublicOnly.Control("tcp", "127.0.0.1:80", nil); err == nil {
		t.Error("expected loopback dial to be refused")
	}
	if err := PublicOnly.Control("tcp", "[2606:4700:4700::1111]:443", nil); err != nil {
		t.Errorf("expected public dial to pass: %v", err)
	}
}
