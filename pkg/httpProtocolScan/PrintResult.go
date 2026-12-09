package httpProtocolScan

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

func PrintResult(result Result, out io.Writer) {
	var (
		messages = []string{}
	)

	slog.Debug("httpProtocolScan: Printing result started")

	if len(result.recommendations) > 0 {
		messages = append(messages, "\nThe following recommendations were found:")
		for _, recommendation := range result.recommendations {
			messages = append(messages, fmt.Sprintf("- %s", recommendation))
		}
	}

	if result.httpRedirectLocation != "" {
		messages = append(messages, redirectMessage("HTTP", result.httpStatusCode, result.httpBodySize, result.httpRedirectChain))
	}

	if result.httpsRedirectLocation != "" {
		messages = append(messages, redirectMessage("HTTPS", result.httpsStatusCode, result.httpsBodySize, result.httpsRedirectChain))
	}

	if len(result.httpVersions) > 0 {
		messages = append(messages, "\nThe following protocols are available for HTTP:")
		for _, version := range result.httpVersions {
			if version != "" {
				messages = append(messages, fmt.Sprintf("- %s", version))
			}
		}
	}

	if len(result.httpsVersions) > 0 {
		messages = append(messages, "\nThe following protocols are available for HTTPS:")
		for _, version := range result.httpsVersions {
			if version != "" {
				messages = append(messages, fmt.Sprintf("- %s", version))
			}
		}
	}

	if len(messages) > 0 {
		if _, err := fmt.Fprintf(out, "\n## HTTP protocol scan results\n"); err != nil {
			slog.Debug("httpProtocolScan: Error writing to output", "error", err)
		}
		for _, message := range messages {
			if _, err := fmt.Fprintf(out, "%s\n", message); err != nil {
				slog.Debug("httpProtocolScan: Error writing to output", "error", err)
			}
		}
	} else {
		slog.Debug("httpProtocolScan: No information found")
	}

	slog.Debug("httpProtocolScan: Printing result completed")

}

func redirectMessage(label string, statusCode int, bodySize int, chain []Hop) string {
	steps := make([]string, 0, len(chain))
	for _, hop := range chain {
		if hop.Status == 0 {
			steps = append(steps, fmt.Sprintf("%s (unreachable or loop)", hop.URL))
		} else {
			steps = append(steps, fmt.Sprintf("%s (%d)", hop.URL, hop.Status))
		}
	}
	return fmt.Sprintf("\n%s redirects (status %d, body %d bytes). Redirect chain: %s\nWeb scans for %s are skipped, because it only redirects.", label, statusCode, bodySize, strings.Join(steps, " -> "), label)
}
