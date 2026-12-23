// Package server implements the HTTPS web server for Growtopia private servers.
package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/oschwald/geoip2-golang/v2"
	"github.com/yoruakio/gowebserver/config"
	"github.com/yoruakio/gowebserver/logger"
)

const (
	// DefaultServerCDN is the default Akamai CDN path for Growtopia 5.63.
	DefaultServerCDN = "0098/181220260/"

	// DefaultLoginURL is the default client login URL when config.LoginUrl is empty or "default".
	DefaultLoginURL = "gt-login.vercel.app"

	// DefaultListenAddr is the default HTTPS listen address.
	DefaultListenAddr = ":443"

	// DefaultCertFile is the default TLS certificate path.
	DefaultCertFile = "ssl/server.crt"

	// DefaultKeyFile is the default TLS private key path.
	DefaultKeyFile = "ssl/server.key"

	// DefaultCacheDir is the root directory containing client cache assets.
	DefaultCacheDir = "./cache"

	// MaxBodySize is the maximum allowed HTTP request body size (512 KiB).
	MaxBodySize = 512 * 1024

	// DefaultMaxConnections is the maximum concurrent requests allowed per IP.
	DefaultMaxConnections = 10

	// DefaultConnRateLimit is the maximum new requests allowed per IP per second.
	DefaultConnRateLimit = 5

	shutdownTimeout = 30 * time.Second
)

// Server wraps the Fiber application, security state, GeoIP reader, and static config values.
type Server struct {
	cfg            config.Config
	app            *fiber.App
	geoDB          *geoip2.Reader
	httpClient     *http.Client
	ipBlacklist    sync.Map
	proxyCache     sync.Map
	connections    sync.Map
	breaker        *circuitBreaker
	trustedRegions map[string]struct{}
	cacheDir       string
	cdnURL         string
	serverData     string
	certFile       string
	keyFile        string
	legacyCertFile string
	legacyKeyFile  string
	stopCleanup    chan struct{}
	closeOnce      sync.Once
}

// New constructs a Server configured from cfg, initializes GeoIP if enabled,
// registers middleware and routes, and starts background cache cleanup.
func New(cfg config.Config) *Server {
	s := newServer(cfg, DefaultCacheDir, true)
	return s
}

func newServer(cfg config.Config, cacheDir string, enableBackground bool) *Server {
	logger.Info("Initializing HTTP Server")

	app := fiber.New(fiber.Config{
		BodyLimit:    MaxBodySize,
		IdleTimeout:  10 * time.Second,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	})

	trustedRegions := make(map[string]struct{}, len(cfg.GeoLocation))
	for _, region := range cfg.GeoLocation {
		if code := strings.ToUpper(strings.TrimSpace(region)); code != "" {
			trustedRegions[code] = struct{}{}
		}
	}

	legacyCert := strings.TrimSpace(cfg.LegacyCert)
	if legacyCert == "" {
		legacyCert = DefaultLegacyCertFile
	}
	legacyKey := strings.TrimSpace(cfg.LegacyKey)
	if legacyKey == "" {
		legacyKey = DefaultLegacyKeyFile
	}

	s := &Server{
		cfg: cfg,
		app: app,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		breaker:        newCircuitBreaker(circuitBreakerLimit, circuitBreakerCooldown),
		trustedRegions: trustedRegions,
		cacheDir:       cacheDir,
		cdnURL:         ResolveServerCDN(cfg.ServerCdn),
		serverData:     buildServerData(cfg),
		certFile:       DefaultCertFile,
		keyFile:        DefaultKeyFile,
		legacyCertFile: legacyCert,
		legacyKeyFile:  legacyKey,
		stopCleanup:    make(chan struct{}),
	}

	if enableBackground && s.cfg.EnableGeo {
		s.initGeoIP(defaultMMDBPath)
	}

	s.registerMiddleware()
	s.registerRoutes()

	if enableBackground {
		go s.cleanupExpiredEntries()
	}

	return s
}

func buildServerData(cfg config.Config) string {
	meta := cfg.ServerMeta
	if meta == "" {
		meta = "default"
	}

	loginURL := cfg.LoginUrl
	if loginURL == "" || loginURL == "default" {
		loginURL = DefaultLoginURL
	}

	// Keep the Growtopia server_data.php pipe-delimited format and end marker intact.
	return fmt.Sprintf(
		"server|%s\n"+
			"port|%s\n"+
			"type|1\n"+
			"# maint|Server is currently down for maintenance. We will be back soon!\n"+
			"loginurl|%s\n"+
			"meta|%s\n"+
			"RTENDMARKERBS1001",
		cfg.Host, cfg.Port, loginURL, meta,
	)
}

func (s *Server) initGeoIP(mmdbPath string) {
	if _, err := os.Stat(mmdbPath); os.IsNotExist(err) {
		if _, legacyErr := os.Stat(legacyMMDBPath); legacyErr == nil {
			logger.Infof("Using existing GeoLite2 database at legacy path: %s", legacyMMDBPath)
			mmdbPath = legacyMMDBPath
		} else {
			logger.Info("GeoLite2-City.mmdb not found, attempting to download...")
			if err := downloadGeoLite2DB(mmdbPath); err != nil {
				logger.Errorf("Failed to download GeoLite2-City.mmdb: %v", err)
				logger.Info("Geo Location will be disabled")
				s.cfg.EnableGeo = false
				return
			}
			logger.Info("GeoLite2-City.mmdb downloaded successfully")
		}
	}

	db, err := openGeoIPDB(mmdbPath)
	if err != nil {
		logger.Errorf("Failed to open GeoLite2-City.mmdb: %v", err)
		logger.Info("Deleting corrupted database file...")
		_ = os.Remove(mmdbPath)
		logger.Info("Geo Location will be disabled")
		s.cfg.EnableGeo = false
		return
	}
	s.geoDB = db
}

// App returns the underlying Fiber application instance.
func (s *Server) App() *fiber.App {
	return s.app
}

func (s *Server) buildTLSConfig() (*tls.Config, error) {
	selector, err := loadTLSCerts(s.certFile, s.keyFile, s.legacyCertFile, s.legacyKeyFile, s.cfg.LegacyHosts)
	if err != nil {
		return nil, err
	}
	return selector.TLSConfig(), nil
}

// Start runs the HTTPS server on DefaultListenAddr and blocks until a termination
// signal (SIGINT/SIGTERM) is received or the listener fails.
func (s *Server) Start() error {
	tlsConfig, err := s.buildTLSConfig()
	if err != nil {
		return err
	}

	tcpLn, err := net.Listen("tcp", DefaultListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", DefaultListenAddr, err)
	}
	tlsLn := tls.NewListener(tcpLn, tlsConfig)

	logger.Infof("Starting HTTPS Server on %s", DefaultListenAddr)

	errChan := make(chan error, 1)
	go func() {
		errChan <- s.app.Listener(tlsLn, fiber.ListenConfig{
			DisableStartupMessage: true,
		})
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	select {
	case err := <-errChan:
		_ = s.Close()
		return err
	case <-sigChan:
		logger.Info("Shutting down server gracefully...")
		shutdownErr := s.app.ShutdownWithTimeout(shutdownTimeout)
		if shutdownErr != nil {
			logger.Errorf("Error during shutdown: %v", shutdownErr)
		}
		closeErr := s.Close()
		logger.Info("Server stopped")
		if shutdownErr != nil {
			return shutdownErr
		}
		return closeErr
	}
}

// Close stops background cleanup and closes the GeoIP database if open.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		close(s.stopCleanup)
		if s.geoDB != nil {
			closeErr = s.geoDB.Close()
		}
	})
	return closeErr
}
