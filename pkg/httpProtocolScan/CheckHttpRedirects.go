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

// Special-purpose ranges that net/netip's IsPrivate and IsGlobalUnicast let through.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved
	netip.MustParsePrefix("fec0::/10"),     // deprecated site-local
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// isPublicIP is deny-by-default: only global unicast addresses outside private and reserved
// ranges pass. An IPv4 address embedded in a NAT64 or 6to4 address must pass as well.
func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	b := addr.As16()
	switch {
	case nat64Prefix.Contains(addr):
		return isPublicIP(net.IP(b[12:16]))
	case sixToFour.Contains(addr):
		return isPublicIP(net.IP(b[2:6]))
	}
	return true
}
