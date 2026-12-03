package tlsScan

import (
	"crypto/tls"
	"log/slog"
	"net"
	"sync"

	"github.com/thetillhoff/webscan/v5/pkg/status"
	"github.com/thetillhoff/webscan/v5/pkg/types"
)

func checkCipher(status *status.Status, target types.Target, ip string, tlsCipher tls.CipherSuite, allowedCiphers chan<- tls.CipherSuite, wg *sync.WaitGroup) {
	var targetEndpoint = net.JoinHostPort(ip, target.Port())

	defer wg.Done()
	defer status.SpinningXOfUpdate()

	slog.Debug("tlsScan: Checking if cipher is available started", "targetEndpoint", targetEndpoint, "cipher", tlsCipher.Name)

	// MaxVersion 1.2: TLS 1.3 ignores CipherSuites, so a 1.3 handshake would pass for every cipher.
	// InsecureSkipVerify: only the negotiation is probed, so an expired or mismatched certificate must not hide ciphers.
	conn, err := tls.DialWithDialer(dialer, "tcp", targetEndpoint, &tls.Config{
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402
		CurvePreferences:   []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
		ServerName:         target.Hostname(),
		CipherSuites: []uint16{
			tlsCipher.ID,
		},
	})

	if err == nil {
		if closeErr := conn.Close(); closeErr != nil {
			slog.Debug("tlsScan: Error closing connection", "error", closeErr)
		}
		allowedCiphers <- tlsCipher
	}

	slog.Debug("tlsScan: Checking if cipher is available completed", "cipher", tlsCipher.Name, "available", err == nil)
}
