// Go Web Server serves growtopia/server_data.php and client cache assets over HTTPS.
package main

import (
	"flag"
	"fmt"

	"github.com/yoruakio/gowebserver/config"
	"github.com/yoruakio/gowebserver/internal/version"
	"github.com/yoruakio/gowebserver/logger"
	"github.com/yoruakio/gowebserver/server"
)

func main() {
	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print application version and exit")
	flag.BoolVar(&showVersion, "v", false, "print application version and exit (shorthand)")
	flag.Parse()

	if showVersion {
		fmt.Println(version.Full())
		return
	}

	cfg, err := config.Load(config.DefaultPath)
	if err != nil {
		logger.Fatalf("Failed to load configuration: %v", err)
	}

	logStartupSummary(cfg)

	srv := server.New(cfg)
	if err := srv.Start(); err != nil {
		logger.Fatalf("Server exited with error: %v", err)
	}
}

func logStartupSummary(cfg config.Config) {
	logger.Infof("=== %s ===", version.Display())
	logger.Infof("Host: %s:%s", cfg.Host, cfg.Port)
	logger.Infof("Login URL: %s", cfg.LoginUrl)
	logger.Infof("Server CDN: %s (resolved: %s)", cfg.ServerCdn, server.ResolveServerCDN(cfg.ServerCdn))
	if cfg.ServerMeta != "" {
		logger.Infof("Server Meta: %s", cfg.ServerMeta)
	}
	logger.Infof("Logging: %v", cfg.Logger)
	logger.Infof("Rate Limit: %d requests per %d minutes", cfg.RateLimit, cfg.RateLimitDuration)
	if cfg.EnableGeo {
		logger.Infof("Geo Location: Enabled (Regions: %v)", cfg.GeoLocation)
	} else {
		logger.Info("Geo Location: Disabled")
	}
	if len(cfg.LegacyHosts) > 0 {
		logger.Infof("Legacy TLS Hosts: %v", cfg.LegacyHosts)
	}
	logger.Info("===========================")
}
