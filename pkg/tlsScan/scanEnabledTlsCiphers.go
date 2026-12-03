package tlsScan

import (
	"crypto/tls"
	"log/slog"
	"slices"
	"sync"

	"github.com/thetillhoff/webscan/v5/pkg/status"
	"github.com/thetillhoff/webscan/v5/pkg/types"
)

func scanEnabledTLSCiphers(status *status.Status, target types.Target, ip string) []tls.CipherSuite {
	var (
		wg sync.WaitGroup

		ciphers = []tls.CipherSuite{}

		enabledTlsCiphersChan chan tls.CipherSuite

		enabledTlsCiphers = []tls.CipherSuite{}
	)

	// Create list of all ciphers that can be probed (Go cannot select TLS 1.3 suites)
	for _, cipher := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.ContainsFunc(cipher.SupportedVersions, func(v uint16) bool { return v < tls.VersionTLS13 }) {
			ciphers = append(ciphers, *cipher)
		}
	}

	enabledTlsCiphersChan = make(chan tls.CipherSuite, len(ciphers))

	slog.Debug("tlsScan: Scanning enabled TLS ciphers started", "count", len(ciphers))

	status.SpinningXOfInit(len(ciphers), "Scanning tls ciphers...")

	for _, cipher := range ciphers {
		wg.Add(1)
		go checkCipher(status, target, ip, cipher, enabledTlsCiphersChan, &wg)
	}

	wg.Wait()
	close(enabledTlsCiphersChan)
	status.SpinningXOfComplete("Scan of enabled tls ciphers completed.")

	for enabledTlsCipher := range enabledTlsCiphersChan {
		enabledTlsCiphers = append(enabledTlsCiphers, enabledTlsCipher)
	}

	slog.Debug("tlsScan: Scanning enabled TLS ciphers completed")

	return enabledTlsCiphers
}
