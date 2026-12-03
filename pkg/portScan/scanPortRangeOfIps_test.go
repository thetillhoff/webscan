package portScan

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/status"
)

func TestScanPortRangeOfIpsFindsOpenPortPerIpFamily(t *testing.T) {
	tests := []struct {
		name    string
		network string
		address string
		ip      string
	}{
		{"ipv4", "tcp4", "127.0.0.1:0", "127.0.0.1"},
		{"ipv6", "tcp6", "[::1]:0", "::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen(tt.network, tt.address)
			if err != nil {
				t.Skipf("%s not available: %v", tt.network, err)
			}
			t.Cleanup(func() { _ = listener.Close() })

			port := uint16(listener.Addr().(*net.TCPAddr).Port)
			st := status.NewStatus(true, &sync.Mutex{}, io.Discard)

			result := scanPortRangeOfIps(&st, []string{tt.ip}, []uint16{port}, time.Second)

			if len(result[tt.ip]) != 1 || result[tt.ip][0] != port {
				t.Fatalf("expected port %d open on %s, got %v", port, tt.ip, result)
			}
		})
	}
}
