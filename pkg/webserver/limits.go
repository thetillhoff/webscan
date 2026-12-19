package webserver

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
	"uuid"
)

const (
	ipQuotaKeyPrefix  = "webscan:limit:ip:"
	cooldownKeyPrefix = "webscan:cooldown:"
)

// clientKey groups IPv6 clients by /64, because one subscriber usually gets a whole /64.
func clientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func validJobID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

func (s *Server) cooldownKey(host string, follow, fullPortScan bool) string {
	return fmt.Sprintf("%s%s:%t:%t", cooldownKeyPrefix, host, follow, fullPortScan)
}

// takeIPQuota counts one scan for the client. It returns how long the client
// must wait when the limit is reached, or 0 when the scan may start.
func (s *Server) takeIPQuota(ctx context.Context, remoteIP string) (time.Duration, error) {
	if s.ipScanLimit <= 0 {
		return 0, nil
	}
	key := ipQuotaKeyPrefix + clientKey(remoteIP)
	pipe := s.redis.TxPipeline()
	count := pipe.Incr(ctx, key)
	pipe.ExpireNX(ctx, key, s.ipScanWindow)
	ttl := pipe.TTL(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	if count.Val() <= int64(s.ipScanLimit) {
		return 0, nil
	}
	return max(ttl.Val(), time.Second), nil
}

// writeRecentJob answers a request for a host that is still in its cooldown. Only
// an identical target gets the recent scan: another path or port of the host could
// show the target and results of another client.
func (s *Server) writeRecentJob(w http.ResponseWriter, r *http.Request, cooldownKey, jobID, target string) {
	job, err := s.loadJob(r.Context(), jobID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load recent scan of this target"})
		return
	}
	if job.Target == target {
		writeJSON(w, http.StatusOK, job)
		return
	}
	ttl, err := s.redis.TTL(r.Context(), cooldownKey).Result()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limiter unavailable"})
		return
	}
	retryAfter := max(ttl, time.Second)
	writeRetryAfter(w, retryAfter, fmt.Sprintf("this host was scanned recently, retry in %s", retryAfter))
}

func writeRetryAfter(w http.ResponseWriter, retryAfter time.Duration, message string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": message})
}

// streamLimiter caps the open status streams per client. The count lives in
// memory, because each stream holds a connection to this process.
type streamLimiter struct {
	max  int
	mu   sync.Mutex
	open map[string]int
}

func newStreamLimiter(maxPerClient int) *streamLimiter {
	return &streamLimiter{max: maxPerClient, open: map[string]int{}}
}

func (l *streamLimiter) acquire(remoteIP string) bool {
	if l.max <= 0 {
		return true
	}
	key := clientKey(remoteIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[key] >= l.max {
		return false
	}
	l.open[key]++
	return true
}

func (l *streamLimiter) release(remoteIP string) {
	if l.max <= 0 {
		return
	}
	key := clientKey(remoteIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open[key]--
	if l.open[key] <= 0 {
		delete(l.open, key)
	}
}
