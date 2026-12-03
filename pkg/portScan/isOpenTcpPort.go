package portScan

import (
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/thetillhoff/webscan/v5/pkg/status"
)

// Checks whether a tcp connection can be established to the specified <ip>:<port> combo.
func isOpenTcpPort(wg *sync.WaitGroup, status *status.Status, ipPortTuple IpPortTuple, portChannel chan IpPortTuple, timeout time.Duration) {
	// Deferred calls run last-in first-out: Done must run last, so the progress update finishes before Wait returns.
	defer wg.Done()
	defer status.SpinningXOfUpdate()

	slog.Debug("portScan: Checking tcp port started", "ip", ipPortTuple.Ip, "port", ipPortTuple.Port)

	// JoinHostPort brackets IPv6 addresses, which "ip:port" concatenation does not.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ipPortTuple.Ip, strconv.FormatUint(uint64(ipPortTuple.Port), 10)), timeout)

	if err == nil {

		_ = conn.Close()

		portChannel <- ipPortTuple // Write ip & port combo to channel only if it was open

		slog.Debug("portScan: Checking tcp port completed", "ip", ipPortTuple.Ip, "port", ipPortTuple.Port, "isOpen", true)

	} else {

		slog.Debug("portScan: Checking tcp port completed", "ip", ipPortTuple.Ip, "port", ipPortTuple.Port, "isOpen", false)

	}
}
