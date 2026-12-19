// Package netguard decides which addresses a scan may connect to.
package netguard

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/quic-go/quic-go"
)

// Guard rejects connections to non-public and blocklisted addresses.
// A nil *Guard allows every address, so the CLI can scan private networks.
type Guard struct {
	allowPrivate bool
	blocked      []netip.Prefix
}

// PublicOnly allows only globally routable unicast addresses.
var PublicOnly = &Guard{}

func New(allowPrivate bool, blocked []netip.Prefix) *Guard {
	return &Guard{allowPrivate: allowPrivate, blocked: blocked}
}

func (g *Guard) Allowed(ip net.IP) bool {
	if g == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !g.allowPrivate && !IsPublic(addr) {
		return false
	}
	for _, prefix := range g.blocked {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// Control is a net.Dialer Control function. It runs after DNS resolution, so a
// hostname that resolves to a blocked address (also by DNS rebinding) cannot connect.
func (g *Guard) Control(_, address string, _ syscall.RawConn) error {
	if g == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if !g.Allowed(net.ParseIP(host)) {
		return fmt.Errorf("connection to %s is not allowed", host)
	}
	return nil
}

// DialQUIC is an http3.Transport Dial function. QUIC uses UDP sockets that bypass
// net.Dialer, so it resolves the host itself and dials the checked address.
func (g *Guard) DialQUIC(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	if g == nil {
		return quic.DialAddrEarly(ctx, addr, tlsCfg, cfg)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !g.Allowed(ip.IP) {
			return nil, fmt.Errorf("connection to %s is not allowed", ip.IP)
		}
	}
	return quic.DialAddrEarly(ctx, net.JoinHostPort(ips[0].IP.String(), port), tlsCfg, cfg)
}

// Special-purpose IPv4 ranges that netip's IsPrivate and IsGlobalUnicast let through.
var reservedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Special-purpose IPv6 ranges inside 2000::/3. Everything outside 2000::/3 is denied,
// which also covers NAT64, IPv4-compatible and site-local addresses.
var (
	globalV6   = netip.MustParsePrefix("2000::/3")
	reservedV6 = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // Teredo
		netip.MustParsePrefix("2001:db8::/32"), // documentation
		netip.MustParsePrefix("2002::/16"),     // 6to4 embeds an IPv4 address
	}
)

// IsPublic is an allowlist: only globally routable unicast addresses pass.
func IsPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	reserved := reservedV4
	if addr.Is6() {
		if !globalV6.Contains(addr) {
			return false
		}
		reserved = reservedV6
	}
	for _, prefix := range reserved {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
