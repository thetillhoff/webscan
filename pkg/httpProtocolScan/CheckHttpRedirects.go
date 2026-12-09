package httpProtocolScan

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"syscall"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/types"
)

const maxRedirectHops = 10

// Hop is one URL of a redirect chain. Status 0 means the URL was unreachable.
type Hop struct {
	URL    string
	Status int
}

type redirectCheck struct {
	statusCode int
	location   string // empty if the target does not redirect
	bodySize   int    // body of the first response
	chain      []Hop  // first hop is the target itself; only set when it redirects
}

func isRedirectStatus(statusCode int) bool {
	return statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308
}

// CheckHTTPRedirects requests the target without following redirects, then walks the
// redirect chain hop by hop (at most maxRedirectHops) to report where it ends.
func CheckHTTPRedirects(target types.Target, timeout time.Duration) (redirectCheck, error) {
	var result redirectCheck

	slog.Debug(fmt.Sprintf("httpProtocolScan: Checking %s redirects started", target.Schema().String()))

	noFollowClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// Hops to other hosts come from the server's Location header, so they must not
	// reach internal addresses (SSRF). Checked at connect time, after DNS resolution.
	publicOnlyClient := &http.Client{
		Timeout:       timeout,
		CheckRedirect: noFollowClient.CheckRedirect,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Control: func(_, address string, _ syscall.RawConn) error {
					host, _, splitErr := net.SplitHostPort(address)
					if splitErr != nil || !isPublicIP(net.ParseIP(host)) {
						return errors.New("redirect hop to a non-public address")
					}
					return nil
				},
			}).DialContext,
		},
	}

	resp, err := noFollowClient.Get(target.UrlString())
	if err != nil {
		if os.IsTimeout(err) {
			return result, errors.New("http call exceeded timeout")
		}
		slog.Debug(fmt.Sprintf("httpProtocolScan: Checking %s redirects unsuccessful", target.Schema().String()), "error", err)
		return result, err
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	result.statusCode = resp.StatusCode
	result.bodySize = len(body)

	if !isRedirectStatus(resp.StatusCode) {
		return result, nil
	}

	result.location = resp.Header.Get("Location")
	current := target.UrlString()
	result.chain = []Hop{{current, resp.StatusCode}}
	visited := map[string]bool{current: true}
	location := result.location

	for len(result.chain) < maxRedirectHops && location != "" {
		base, parseErr := url.Parse(current)
		next, nextErr := url.Parse(location)
		if parseErr != nil || nextErr != nil {
			break
		}
		resolved := base.ResolveReference(next)
		current = resolved.String()
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			result.chain = append(result.chain, Hop{current, 0})
			break
		}
		if visited[current] {
			result.chain = append(result.chain, Hop{current, 0})
			break
		}
		visited[current] = true

		hopClient := publicOnlyClient
		if resolved.Hostname() == target.Hostname() {
			hopClient = noFollowClient
		}
		hopResp, hopErr := hopClient.Get(current)
		if hopErr != nil {
			result.chain = append(result.chain, Hop{current, 0})
			break
		}
		_ = hopResp.Body.Close()
		result.chain = append(result.chain, Hop{current, hopResp.StatusCode})

		location = ""
		if isRedirectStatus(hopResp.StatusCode) {
			location = hopResp.Header.Get("Location")
		}
	}

	slog.Debug(fmt.Sprintf("httpProtocolScan: Checking %s redirects completed", target.Schema().String()), "statusCode", result.statusCode, "redirectLocation", result.location, "hops", len(result.chain))

	return result, nil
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

// isPublicIP is an allowlist: only globally routable unicast addresses pass.
func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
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
