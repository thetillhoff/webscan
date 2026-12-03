package tlsScan

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/thetillhoff/webscan/v5/pkg/status"
	"github.com/thetillhoff/webscan/v5/pkg/types"
)

// A TLS 1.3 server with a self-signed certificate must only list the TLS 1.2 ciphers it really accepts.
func TestScanEnabledTLSCiphers(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		},
	}
	server.StartTLS()
	defer server.Close()

	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	target, err := types.NewTarget("https://" + host + ":" + port)
	if err != nil {
		t.Fatal(err)
	}
	s := status.NewStatus(true, &sync.Mutex{}, io.Discard)

	got := map[string]bool{}
	for _, cipher := range scanEnabledTLSCiphers(&s, target, host) {
		got[cipher.Name] = true
	}

	want := map[string]bool{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": true,
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":    true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected exactly %v, got %v", want, got)
	}
	for name := range want {
		if !got[name] {
			t.Fatalf("expected %s to be enabled, got %v", name, got)
		}
	}
}
