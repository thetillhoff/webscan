package webserver

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/thetillhoff/webscan/v5/pkg/netguard"
	"github.com/thetillhoff/webscan/v5/pkg/webscan"
)

const (
	defaultStaleTimeout       = 30 * time.Second
	defaultMaxRequestBytes    = int64(4096)
	defaultMaxTargetLength    = 2048
	defaultMaxConcurrentScans = 1
	defaultMaxQueueSize       = 1000
	defaultJobTTL             = 24 * time.Hour

	// serverWriteTimeout bounds ordinary (non-streaming) handlers. The SSE
	// status stream overrides this per-connection since a scan (and thus its
	// stream) may legitimately run far longer, bounded by staleTimeout
	// instead.
	serverWriteTimeout = 60 * time.Second
)

var (
	//go:embed static/*
	staticAssets embed.FS

	//go:embed templates/*
	htmlTemplates embed.FS
)

type Server struct {
	version             string
	writeMutex          *sync.Mutex
	dnsServer           string
	follow              bool
	requestTimeout      time.Duration
	scanOptions         webscan.ScanOptions
	disableColor        bool
	port                string
	router              http.Handler
	templates           *template.Template
	staleTimeout        time.Duration
	maxRequestBodyBytes int64
	maxTargetLength     int
	workerCount         int
	maxQueueSize        int
	jobTTL              time.Duration
	redis               *redis.Client
	queueKey            string
	jobPrefix           string
	blockedDomains      []string
	guard               *netguard.Guard
	ipScanLimit         int
	ipScanWindow        time.Duration
	targetCooldown      time.Duration
	streams             *streamLimiter
}

func NewServer(
	version string,
	noColor bool,
	dnsServer string,
	followRedirects bool,
	requestTimeout time.Duration,
	port string,
	writeMutex *sync.Mutex,
	staleTimeout time.Duration,
	maxConcurrentScans int,
	maxRequestBodyBytes int64,
	redisAddr string,
	redisPassword string,
	redisDB int,
	maxQueueSize int,
	domainBlocklist []string,
	ipBlocklist []string,
	allowPrivateTargets bool,
	ipScanLimit int,
	ipScanWindow time.Duration,
	targetCooldown time.Duration,
	maxStreamsPerIP int,
) (*Server, error) {
	if writeMutex == nil {
		writeMutex = &sync.Mutex{}
	}
	if staleTimeout <= 0 {
		staleTimeout = defaultStaleTimeout
	}
	if maxConcurrentScans <= 0 {
		maxConcurrentScans = defaultMaxConcurrentScans
	}
	if maxRequestBodyBytes <= 0 {
		maxRequestBodyBytes = defaultMaxRequestBytes
	}

	if maxQueueSize <= 0 {
		maxQueueSize = defaultMaxQueueSize
	}
	if redisAddr == "" {
		redisAddr = "127.0.0.1:6379"
	}

	tmpl := template.Must(template.ParseFS(htmlTemplates, "templates/*"))
	redisClient := redis.NewClient(&redis.Options{
		Addr:     redisAddr,
		Password: redisPassword,
		DB:       redisDB,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := redisClient.Ping(ctx).Err(); err != nil {
		return nil, err
	}

	if requestTimeout <= 0 {
		requestTimeout = 5 * time.Second
	}

	var blockedPrefixes []netip.Prefix
	for _, entry := range ipBlocklist {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q in IP_BLOCKLIST: %w", entry, err)
		}
		blockedPrefixes = append(blockedPrefixes, prefix.Masked())
	}

	server := &Server{
		version:             version,
		writeMutex:          writeMutex,
		dnsServer:           dnsServer,
		follow:              followRedirects,
		requestTimeout:      requestTimeout,
		scanOptions:         webscan.WebScanOptions(),
		port:                port,
		disableColor:        noColor,
		templates:           tmpl,
		staleTimeout:        staleTimeout,
		maxRequestBodyBytes: maxRequestBodyBytes,
		maxTargetLength:     defaultMaxTargetLength,
		workerCount:         maxConcurrentScans,
		maxQueueSize:        maxQueueSize,
		jobTTL:              defaultJobTTL,
		redis:               redisClient,
		queueKey:            "webscan:jobs:queue",
		jobPrefix:           "webscan:job:",
		blockedDomains:      domainBlocklist,
		guard:               netguard.New(allowPrivateTargets, blockedPrefixes),
		ipScanLimit:         ipScanLimit,
		ipScanWindow:        ipScanWindow,
		targetCooldown:      targetCooldown,
		streams:             newStreamLimiter(maxStreamsPerIP),
	}

	server.setupRouter()
	return server, nil
}

func (s *Server) setupRouter() {
	mux := http.NewServeMux()

	staticFiles, err := fs.Sub(staticAssets, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))

	mux.HandleFunc("GET /", s.indexHandler)
	mux.HandleFunc("GET /scan", s.scanPageHandler)
	mux.HandleFunc("GET /api/health", s.healthHandler)
	mux.HandleFunc("POST /api/scan", s.scanHandler)
	mux.HandleFunc("GET /api/scan/{id}/events", s.scanEventsHandler)
	mux.HandleFunc("GET /api/scan/", s.scanStatusHandler)

	s.router = s.withRequestLogging(mux)
}

func (s *Server) withRequestLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		next.ServeHTTP(w, r)
	})
}

// setSecurityHeaders applies baseline hardening to every response. The CSP
// allows 'self' scripts/styles plus inline style attributes used by the
// templates, and forbids framing.
func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
}

func (s *Server) healthHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "healthy"})
}

func (s *Server) Run() error {
	slog.Info("Starting webscan web server", "port", s.port)
	ctx, cancelWorkers := context.WithCancel(context.Background())
	for i := 0; i < s.workerCount; i++ {
		go s.runWorker(ctx, i+1)
	}
	defer cancelWorkers()

	server := &http.Server{
		Addr:         ":" + s.port,
		Handler:      s.router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: serverWriteTimeout,
		IdleTimeout:  120 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	serverErrors := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErrors <- err
		}
		close(serverErrors)
	}()

	select {
	case err := <-serverErrors:
		return err
	case <-stop:
		slog.Info("Shutting down web server...")
		cancelWorkers()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
}
