// Package config loads, creates, and validates the server JSON configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	// DefaultPath is the default location of the JSON configuration file.
	DefaultPath = "config.json"

	// DefaultLegacyCert is the default path for the optional legacy TLS certificate.
	DefaultLegacyCert = "ssl/server.legacy.crt"

	// DefaultLegacyKey is the default path for the optional legacy TLS private key.
	DefaultLegacyKey = "ssl/server.legacy.key"
)

// Config defines runtime settings for the Growtopia private server web server.
type Config struct {
	// Host is the ENet server host returned by /growtopia/server_data.php.
	Host string `json:"host"`
	// Port is the ENet server port returned by /growtopia/server_data.php.
	Port string `json:"port"`
	// LoginUrl is the login URI returned to clients; "default" uses the built-in login URL.
	LoginUrl string `json:"loginUrl"`
	// ServerCdn is the CDN path or base URL used for missing cache files; "default" uses the built-in CDN path.
	ServerCdn string `json:"serverCdn"`
	// ServerMeta is the meta value returned by /growtopia/server_data.php.
	ServerMeta string `json:"serverMeta"`

	// Logger enables request and security event logging when true.
	Logger bool `json:"isLogging"`

	// RateLimit is the maximum number of requests allowed per IP within RateLimitDuration minutes.
	RateLimit int `json:"rateLimit"`
	// RateLimitDuration is the rate limiter window length in minutes.
	RateLimitDuration int `json:"rateLimitDuration"`

	// GeoLocation lists ISO 3166-1 alpha-2 country codes allowed when EnableGeo is true.
	GeoLocation []string `json:"trustedRegions"`
	// EnableGeo enables GeoLite2 country filtering when true.
	EnableGeo bool `json:"enableGeo"`

	// LegacyCert is the path to the optional legacy/PC TLS certificate.
	LegacyCert string `json:"legacyCert"`
	// LegacyKey is the path to the optional legacy/PC TLS private key.
	LegacyKey string `json:"legacyKey"`
	// LegacyHosts lists SNI hostnames that should always receive the legacy TLS certificate.
	LegacyHosts []string `json:"legacyHosts"`
}

// Default returns the default server configuration.
func Default() Config {
	return Config{
		Host:              "127.0.0.1",
		Port:              "17091",
		LoginUrl:          "default",
		ServerCdn:         "default",
		ServerMeta:        "",
		Logger:            true,
		RateLimit:         300,
		RateLimitDuration: 5,
		EnableGeo:         false,
		GeoLocation:       []string{"ID", "SG", "MY"},
		LegacyCert:        DefaultLegacyCert,
		LegacyKey:         DefaultLegacyKey,
		LegacyHosts:       []string{},
	}
}

// Load reads and validates the configuration at path.
// If the file does not exist, Load writes Default() to path and returns it.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Create(path)
		}
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}

	if err := Validate(&cfg); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}

	return cfg, nil
}

// Create writes the default configuration as formatted JSON to path and returns it.
func Create(path string) (Config, error) {
	cfg := Default()

	data, err := json.MarshalIndent(cfg, "", "    ")
	if err != nil {
		return Config{}, fmt.Errorf("marshal default config: %w", err)
	}
	data = append(data, '\n')

	if err := os.WriteFile(path, data, 0644); err != nil {
		return Config{}, fmt.Errorf("write config %q: %w", path, err)
	}

	return cfg, nil
}

// Validate normalizes string fields and verifies that cfg contains valid server settings.
func Validate(cfg *Config) error {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.Port = strings.TrimSpace(cfg.Port)
	cfg.LoginUrl = strings.TrimSpace(cfg.LoginUrl)
	cfg.ServerCdn = strings.TrimSpace(cfg.ServerCdn)
	cfg.ServerMeta = strings.TrimSpace(cfg.ServerMeta)
	cfg.LegacyCert = strings.TrimSpace(cfg.LegacyCert)
	cfg.LegacyKey = strings.TrimSpace(cfg.LegacyKey)

	if cfg.LegacyCert == "" {
		cfg.LegacyCert = DefaultLegacyCert
	}
	if cfg.LegacyKey == "" {
		cfg.LegacyKey = DefaultLegacyKey
	}

	normalizedHosts := make([]string, 0, len(cfg.LegacyHosts))
	for _, host := range cfg.LegacyHosts {
		if h := strings.TrimSpace(host); h != "" {
			normalizedHosts = append(normalizedHosts, h)
		}
	}
	cfg.LegacyHosts = normalizedHosts

	if cfg.Host == "" {
		return fmt.Errorf("host cannot be empty")
	}
	if cfg.Port == "" {
		return fmt.Errorf("port cannot be empty")
	}
	portNum, err := strconv.Atoi(cfg.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("port must be a number between 1 and 65535")
	}
	if cfg.RateLimit <= 0 {
		return fmt.Errorf("rateLimit must be greater than 0")
	}
	if cfg.RateLimitDuration <= 0 {
		return fmt.Errorf("rateLimitDuration must be greater than 0")
	}
	return nil
}
