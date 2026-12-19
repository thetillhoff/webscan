package cachedHttpGetClient

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/netguard"
)

func TestClientGuardRefusesRedirectToInternalHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("internal"))
	}))
	defer srv.Close()

	if _, _, err := NewClient(time.Second, 10, false, "test", nil).Get(srv.URL); err != nil {
		t.Fatalf("expected unguarded client to connect: %v", err)
	}
	if _, _, err := NewClient(time.Second, 10, false, "test", netguard.PublicOnly).Get(srv.URL); err == nil {
		t.Fatal("expected guarded client to refuse a loopback host")
	}
}
