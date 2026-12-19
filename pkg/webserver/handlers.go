package webserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/redis/go-redis/v9"
	"github.com/thetillhoff/webscan/v5/pkg/netguard"
	"github.com/thetillhoff/webscan/v5/pkg/types"
)

type ScanRequest struct {
	Target       string `json:"target"`
	Follow       *bool  `json:"follow,omitempty"`
	FullPortScan *bool  `json:"full_port_scan,omitempty"`
}

type ScanResponse struct {
	JobID     string    `json:"job_id,omitempty"`
	Target    string    `json:"target,omitempty"`
	Status    string    `json:"status"`
	Results   string    `json:"results,omitempty"`
	Stderr    string    `json:"stderr,omitempty"`
	Error     string    `json:"error,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Duration  string    `json:"duration,omitempty"`
}

func (s *Server) scanHandler(w http.ResponseWriter, r *http.Request) {
	remoteIP := getRemoteIP(r)
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

	r.Body = http.MaxBytesReader(w, r.Body, s.maxRequestBodyBytes)
	defer func() { _ = r.Body.Close() }()

	var req ScanRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("invalid request: %v", err),
		})
		return
	}

	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target cannot be empty"})
		return
	}
	if len(req.Target) > s.maxTargetLength {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("target too long (max %d chars)", s.maxTargetLength),
		})
		return
	}

	target, err := s.parseAllowedTarget(r.Context(), req.Target)
	if errors.Is(err, errTargetNotAllowed) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target"})
		return
	}

	follow := s.follow
	if req.Follow != nil {
		follow = *req.Follow
	}

	fullPortScan := false
	if req.FullPortScan != nil {
		fullPortScan = *req.FullPortScan
	}

	// One scan per host and options in each cooldown, so that nobody can use this
	// service to hammer one host.
	cooldownKey := s.cooldownKey(target.Hostname(), follow, fullPortScan)
	if recentJobID, err := s.redis.Get(r.Context(), cooldownKey).Result(); err == nil {
		s.writeRecentJob(w, r, cooldownKey, recentJobID, req.Target)
		return
	} else if err != redis.Nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limiter unavailable"})
		return
	}

	queueLen, err := s.redis.LLen(r.Context(), s.queueKey).Result()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "queue unavailable"})
		return
	}
	if queueLen >= int64(s.maxQueueSize) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "queue full, please retry shortly"})
		return
	}

	retryAfter, err := s.takeIPQuota(r.Context(), remoteIP)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limiter unavailable"})
		return
	}
	if retryAfter > 0 {
		writeRetryAfter(w, retryAfter, fmt.Sprintf("scan limit reached (%d per %s), retry in %s", s.ipScanLimit, s.ipScanWindow, retryAfter))
		return
	}

	jobID := uuid.NewV4().String()
	if s.targetCooldown > 0 {
		created, err := s.redis.SetNX(r.Context(), cooldownKey, jobID, s.targetCooldown).Result()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limiter unavailable"})
			return
		}
		if !created { // another request for this target won the race
			recentJobID, err := s.redis.Get(r.Context(), cooldownKey).Result()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limiter unavailable"})
				return
			}
			s.writeRecentJob(w, r, cooldownKey, recentJobID, req.Target)
			return
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	jobKey := s.jobKey(jobID)
	values := map[string]any{
		"id":             jobID,
		"target":         req.Target,
		"follow":         strconv.FormatBool(follow),
		"full_port_scan": strconv.FormatBool(fullPortScan),
		"status":         statusQueued,
		"created_at":     now,
	}
	if err := s.redis.HSet(r.Context(), jobKey, values).Err(); err != nil {
		s.redis.Del(r.Context(), cooldownKey)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not persist job"})
		return
	}
	if err := s.redis.Expire(r.Context(), jobKey, s.jobTTL).Err(); err != nil {
		slog.Warn("could not set job ttl", "job_id", jobID, "error", err)
	}
	if err := s.redis.LPush(r.Context(), s.queueKey, jobID).Err(); err != nil {
		s.redis.Del(r.Context(), cooldownKey)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not enqueue job"})
		return
	}

	slog.Info("Queued scan job", "job_id", jobID, "target", req.Target, "remote_ip", remoteIP)
	writeJSON(w, http.StatusAccepted, ScanResponse{
		JobID:     jobID,
		Target:    req.Target,
		Status:    statusQueued,
		Timestamp: time.Now().UTC(),
	})
}

func (s *Server) scanStatusHandler(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/scan/"))
	if !validJobID(jobID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid job id"})
		return
	}

	job, err := s.loadJob(r.Context(), jobID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}

	writeJSON(w, http.StatusOK, job)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Warn("failed to encode json response", "error", err)
	}
}

var errTargetNotAllowed = errors.New("target is not allowed")

// parseAllowedTarget uses the parser of the scan engine, so the check sees the
// same host that the scan connects to.
func (s *Server) parseAllowedTarget(ctx context.Context, raw string) (types.Target, error) {
	target, err := types.NewTarget(raw)
	if err != nil {
		return target, err
	}
	if s.isBlocked(ctx, target.Hostname()) {
		return target, errTargetNotAllowed
	}
	return target, nil
}

// isBlocked refuses a target early, with a clear message. The guard in the scan
// engine checks each connection again, which also covers DNS rebinding and redirects.
func (s *Server) isBlocked(ctx context.Context, host string) bool {
	host = strings.ToLower(host)

	if ip := net.ParseIP(host); ip != nil {
		return !s.guard.Allowed(ip)
	}

	for _, entry := range s.blockedDomains {
		if host == entry || strings.HasSuffix(host, "."+entry) {
			return true
		}
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		// A name without addresses gets only a DNS scan, which connects to no host.
		var dnsErr *net.DNSError
		return !errors.As(err, &dnsErr) || !dnsErr.IsNotFound
	}
	for _, addr := range addrs {
		if !s.guard.Allowed(addr.IP) {
			return true
		}
	}
	return false
}

func (s *Server) indexHandler(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q != "" {
		dest := "/scan?q=" + url.QueryEscape(q)
		if r.URL.Query().Get("follow") == "1" {
			dest += "&follow=1"
		}
		if r.URL.Query().Get("fullport") == "1" {
			dest += "&fullport=1"
		}
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.ExecuteTemplate(w, "index.html", map[string]any{
		"title":   "webscan",
		"version": s.version,
	}); err != nil {
		slog.Error("failed to render index template", "error", err)
		http.Error(w, "template rendering failed", http.StatusInternalServerError)
	}
}

func (s *Server) scanPageHandler(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	follow := r.URL.Query().Get("follow") == "1"
	fullPort := r.URL.Query().Get("fullport") == "1"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.ExecuteTemplate(w, "scan.html", map[string]any{
		"title":    "webscan — " + q,
		"version":  s.version,
		"query":    q,
		"follow":   follow,
		"fullPort": fullPort,
	}); err != nil {
		slog.Error("failed to render scan template", "error", err)
		http.Error(w, "template rendering failed", http.StatusInternalServerError)
	}
}

// getRemoteIP returns the client IP. A proxy appends the address of its peer to
// X-Forwarded-For, so only the right end of the list is trustworthy: the client
// can write any value to the left. The header counts only when the direct peer
// is an internal proxy.
func getRemoteIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}

	peerAddr, err := netip.ParseAddr(peer)
	if err != nil || netguard.IsPublic(peerAddr) {
		return peer
	}

	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(header, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		if netguard.IsPublic(addr) {
			return addr.Unmap().String()
		}
	}
	return peer
}
