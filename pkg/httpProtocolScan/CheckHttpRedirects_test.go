package httpProtocolScan

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/types"
)

func TestCheckHTTPRedirectsFollowsChain(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusMovedPermanently) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/c", http.StatusFound) })
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	target, err := types.NewTarget(srv.URL + "/a")
	if err != nil {
		t.Fatal(err)
	}
	got, err := CheckHTTPRedirects(target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.statusCode != 301 || got.location != "/b" || len(got.chain) != 3 || got.chain[2].Status != 200 {
		t.Fatalf("unexpected result: %+v", got)
	}

	target, _ = types.NewTarget(srv.URL + "/loop")
	got, err = CheckHTTPRedirects(target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if last := got.chain[len(got.chain)-1]; last.Status != 0 {
		t.Fatalf("loop not detected: %+v", got.chain)
	}

	target, _ = types.NewTarget(srv.URL + "/c")
	got, _ = CheckHTTPRedirects(target, time.Second)
	if got.location != "" || got.chain != nil || got.bodySize != 2 {
		t.Fatalf("unexpected non-redirect result: %+v", got)
	}
}

func TestCheckHTTPRedirectsRefusesPrivateHopOnOtherHost(t *testing.T) {
	var port string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" {
			_, _ = w.Write([]byte("secret"))
			return
		}
		http.Redirect(w, r, "http://localhost:"+port+"/internal", http.StatusFound)
	}))
	defer srv.Close()
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())

	target, _ := types.NewTarget(srv.URL + "/start")
	got, err := CheckHTTPRedirects(target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if last := got.chain[len(got.chain)-1]; last.Status != 0 {
		t.Fatalf("private hop on another host was fetched: %+v", got.chain)
	}
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::1": true,
		"127.0.0.1": false, "0.0.0.0": false, "10.0.0.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "198.18.0.1": false, "240.0.0.1": false, "192.0.0.1": false, "fec0::1": false, "64:ff9b::7f00:1": false, "64:ff9b::5db8:d822": false, "2001::1": false, "2001:db8::1": false, "::ffff:7f00:1": false, "::7f00:1": false, "100::1": false, "0.1.2.3": false, "2002:7f00:1::1": false, "224.0.0.1": false, "::1": false, "::": false, "::ffff:127.0.0.1": false, "fd00::1": false,
	} {
		if got := isPublicIP(net.ParseIP(ip)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}
