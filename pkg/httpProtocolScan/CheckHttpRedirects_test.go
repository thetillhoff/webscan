package httpProtocolScan

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/netguard"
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
	got, err := CheckHTTPRedirects(target, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.statusCode != 301 || got.location != "/b" || len(got.chain) != 3 || got.chain[2].Status != 200 {
		t.Fatalf("unexpected result: %+v", got)
	}

	target, _ = types.NewTarget(srv.URL + "/loop")
	got, err = CheckHTTPRedirects(target, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if last := got.chain[len(got.chain)-1]; last.Status != 0 {
		t.Fatalf("loop not detected: %+v", got.chain)
	}

	target, _ = types.NewTarget(srv.URL + "/c")
	got, _ = CheckHTTPRedirects(target, time.Second, nil)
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
	got, err := CheckHTTPRedirects(target, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if last := got.chain[len(got.chain)-1]; last.Status != 0 {
		t.Fatalf("private hop on another host was fetched: %+v", got.chain)
	}
}

func TestCheckHTTPRedirectsGuardRefusesTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret"))
	}))
	defer srv.Close()

	target, _ := types.NewTarget(srv.URL)
	if _, err := CheckHTTPRedirects(target, time.Second, netguard.PublicOnly); err == nil {
		t.Fatal("expected the guard to refuse a loopback target")
	}
}
