package httpProtocolScan

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/netguard"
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

func guardedNoFollowClient(timeout time.Duration, guard *netguard.Guard) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext:     (&net.Dialer{Control: guard.Control}).DialContext,
		},
	}
}

func isRedirectStatus(statusCode int) bool {
	return statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308
}

// CheckHTTPRedirects requests the target without following redirects, then walks the
// redirect chain hop by hop (at most maxRedirectHops) to report where it ends.
func CheckHTTPRedirects(target types.Target, timeout time.Duration, guard *netguard.Guard) (redirectCheck, error) {
	var result redirectCheck

	slog.Debug(fmt.Sprintf("httpProtocolScan: Checking %s redirects started", target.Schema().String()))

	noFollowClient := guardedNoFollowClient(timeout, guard)

	// Hops to other hosts come from the server's Location header, so they must not
	// reach internal addresses, also when the caller scans without a guard.
	hopGuard := guard
	if hopGuard == nil {
		hopGuard = netguard.PublicOnly
	}
	publicOnlyClient := guardedNoFollowClient(timeout, hopGuard)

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
