package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCreatesDefaultWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected config file to be created: %v", err)
	}

	want := Default()
	if cfg.Host != want.Host || cfg.Port != want.Port || cfg.ServerCdn != want.ServerCdn || cfg.RateLimit != want.RateLimit {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadValidCustomJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"host": " 192.168.1.10 ",
		"port": " 17092 ",
		"loginUrl": "login.example.com",
		"serverCdn": "0098/181220260/",
		"serverMeta": "custom",
		"isLogging": false,
		"rateLimit": 100,
		"rateLimitDuration": 1,
		"enableGeo": true,
		"trustedRegions": ["US", "SG"]
	}`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	if cfg.Host != "192.168.1.10" || cfg.Port != "17092" || cfg.ServerMeta != "custom" || !cfg.EnableGeo {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if cfg.LegacyCert != DefaultLegacyCert || cfg.LegacyKey != DefaultLegacyKey {
		t.Fatalf("expected default legacy cert paths, got cert=%q key=%q", cfg.LegacyCert, cfg.LegacyKey)
	}
	if cfg.LegacyHosts == nil || len(cfg.LegacyHosts) != 0 {
		t.Fatalf("expected empty non-nil LegacyHosts when omitted, got %#v", cfg.LegacyHosts)
	}
}

func TestLoadCustomLegacyTLSFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"host": "127.0.0.1",
		"port": "17091",
		"rateLimit": 100,
		"rateLimitDuration": 5,
		"legacyCert": " custom/legacy.crt ",
		"legacyKey": " custom/legacy.key ",
		"legacyHosts": [" www.growtopia1.com ", "", "www.growtopia2.com"]
	}`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	if cfg.LegacyCert != "custom/legacy.crt" || cfg.LegacyKey != "custom/legacy.key" {
		t.Fatalf("unexpected legacy cert paths: cert=%q key=%q", cfg.LegacyCert, cfg.LegacyKey)
	}
	if len(cfg.LegacyHosts) != 2 || cfg.LegacyHosts[0] != "www.growtopia1.com" || cfg.LegacyHosts[1] != "www.growtopia2.com" {
		t.Fatalf("unexpected LegacyHosts: %#v", cfg.LegacyHosts)
	}
}

func TestLoadMalformedJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{invalid"), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	if _, err := Load(path); err == nil {
		t.Fatal("expected error for malformed JSON, got nil")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{name: "valid default", mutate: func(*Config) {}, wantErr: false},
		{name: "empty host", mutate: func(c *Config) { c.Host = "   " }, wantErr: true},
		{name: "empty port", mutate: func(c *Config) { c.Port = "" }, wantErr: true},
		{name: "non-numeric port", mutate: func(c *Config) { c.Port = "abc" }, wantErr: true},
		{name: "port zero", mutate: func(c *Config) { c.Port = "0" }, wantErr: true},
		{name: "port too high", mutate: func(c *Config) { c.Port = "70000" }, wantErr: true},
		{name: "non-positive rate limit", mutate: func(c *Config) { c.RateLimit = 0 }, wantErr: true},
		{name: "non-positive rate limit duration", mutate: func(c *Config) { c.RateLimitDuration = -1 }, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := Validate(&cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
