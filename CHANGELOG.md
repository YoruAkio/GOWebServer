# Changelog

All notable changes to Go Web Server will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.3.8] - 2026-12-23

### Added

- Dual TLS certificate support on `:443` with a required primary pair (`ssl/server.crt`, `ssl/server.key`) and an optional legacy/PC pair (`ssl/server.legacy.crt`, `ssl/server.legacy.key`) in `server/tls.go`.
- Optional `legacyCert`, `legacyKey`, and `legacyHosts` configuration fields in `config/config.go`, defaulting to `ssl/server.legacy.crt`, `ssl/server.legacy.key`, and `[]` when omitted.
- Per-connection `tls.Config.GetCertificate` selection matching `ClientHelloInfo.ServerName` against `legacyHosts`, falling back to signature-scheme compatibility (RSA, ECDSA P-256/P-384/P-521, Ed25519), and defaulting to the primary certificate when SNI is empty or no legacy certificate is loaded.
- Startup logging for loaded TLS certificate paths and configured `legacyHosts`, with a warning when both legacy files are missing and a startup error when only one legacy file exists or the key does not match the certificate.
- Config and loopback HTTPS tests covering dual TLS loading, fallback warnings, mismatched/half-present legacy pairs, SNI matching, signature-scheme fallback, and empty SNI handshakes.

### Changed

- Replaced Fiber's single-certificate `ListenConfig{CertFile, CertKeyFile}` startup path in `server/server.go` with `net.Listen`, `tls.NewListener`, and `app.Listener` while keeping HTTPS / HTTP/1.1 negotiation (`MinVersion: tls.VersionTLS12`, `NextProtos: ["http/1.1"]`).
- Documented `legacyCert`, `legacyKey`, `legacyHosts`, and dual TLS selection behavior in `README.md`.

### Fixed

- Migrated the `GeoLite2-City.mmdb` dependency repository from Codeberg (`Vo/GOWebServer-Depedencies`) to GitHub (`YoruAkio/GOWebServer-Dependencies`) to fix CI `fetch_deps` failures and automatic database downloads.

## [1.3.7] - 2026-12-23

### Fixed

- Moved `/cache` handling immediately after request logging with `Access-Control-Allow-Origin: *` so parallel Growtopia client asset downloads do not trip DDoS connection or rate limits.
- Hardened `ResolveServerCDN` to trim trailing slashes and strip a trailing `/cache` segment case-insensitively so redirect URLs never contain `/cache/cache/`.

## [1.3.6] - 2026-12-21

### Added

- Semantic versioning via `VERSION`, `internal/version`, startup version banner (`Go Web Server v1.3.6`), and `--version` / `-v` CLI flags.
- Unit tests across `config/config_test.go`, `logger/logger_test.go`, and `server/server_test.go`.
- `test` job (`go vet ./...` and `go test -race -v ./...`) in `.github/workflows/go.yml` prior to builds and releases.

### Changed

- Upgraded Go toolchain requirement from `1.23` to `1.26.0`, migrated from Fiber v2 to `github.com/gofiber/fiber/v3 v3.8.0`, and migrated from GeoIP2 v1 to `github.com/oschwald/geoip2-golang/v2 v2.5.0` using `net/netip`.
- Replaced `github.com/sirupsen/logrus` with a standard library `log/slog` handler keeping the `LEVEL - HH:MM - message` log format.
- Refactored `http/http.go` into focused, GoDoc-documented files under `server/` (`server.go`, `middleware.go`, `cache.go`, `ddos.go`, `proxy.go`, `geoip.go`) and returned errors from `config.Load` / `Create` / `Validate` instead of calling `log.Fatal`.
- Updated default `serverCdn` to `0098/181220260/` (Growtopia 5.63) and added `ResolveServerCDN` and `BuildCDNRedirectURL` support for both Akamai paths and full `http(s)://` base URLs.
- Moved `recover` first and IP blacklist checks ahead of CORS, compression, connection tracking, and rate limiting; used `map[string]struct{}` for O(1) trusted region lookups.
- Updated `README.md` (removed Acknowledgements, updated Go prerequisite to `1.26+`, fixed `config.json` snippet to valid JSON with a configuration table, documented `--version` and tests) and hardened `scripts/setup-ddos-protection.sh` with `set -euo pipefail`.
- Updated GitHub Actions to `checkout@v7`, `setup-go@v7`, `upload-artifact@v7`, `download-artifact@v8`, and `action-gh-release@v3`, injecting build version metadata via `-ldflags` and naming releases `Go Web Server v<version>` for `amd64` (`darwin`, `linux`, `windows`).

### Fixed

- Blocked path traversal attempts in `/cache` (including `..`, backslashes, and `%2e%2e`) and rejected directory listings while preserving the `./cache/cache/...` layout.
- Fixed double slashes in Akamai CDN redirect URLs.
- Prevented unbounded memory growth in `connectionMap` by evicting idle IP trackers and filtering timestamps in place.
- Replaced circuit breaker sleep goroutines with a timestamp cooldown window.
- Skipped external `ip-api.com` proxy checks for loopback, private, link-local, multicast, and unspecified IPs; closed HTTP response bodies per retry and treated non-200 responses as failures.
- Guarded `progressWriter` against unknown `ContentLength` and zero elapsed time, and wrote GeoLite2 downloads to a `.tmp` file before atomic rename.
- Closed the GeoIP reader and stopped background cleanup cleanly on graceful shutdown.

## [e733ec] - 2026-02-05

### Changed

- Updated default `serverCdn` configuration to `0098/040220269/` (Growtopia 5.42).

## [7dcb70] - 2025-12-31

### Added

- Automatic download of `GeoLite2-City.mmdb` on startup when missing.

### Changed

- Updated log formatting, Windows GitHub Actions build configuration, default configuration values, and `README.md`.

## [140faa] - 2025-12-18

### Added

- Application-layer DDoS protection (per-IP connection tracking and rate limits) and Linux OS-level DDoS setup script (`scripts/setup-ddos-protection.sh`).

### Changed

- Expanded release archives to bundle `cache/`, `ssl/`, `README.md`, and `scripts/setup-ddos-protection.sh`.

## [2f323e] - 2025-06-21

### Changed

- Switched default `loginUrl` to the Vercel-hosted login endpoint (`gt-login.vercel.app`) for higher uptime.

## [e70c25] - 2025-01-22

### Added

- Automated GitHub Actions cross-platform `amd64` release builds (`darwin`, `linux`, `windows`) with `GeoLite2-City.mmdb` attached as a release asset.

### Changed

- Updated Go version requirement to `1.23` and added `go clean` before CI builds.

## [2024-12-08]

### Added

- Proxy detection via `ip-api.com` with caching and retry logic, IP blacklisting, request tracking, and the `GOWebServer-Depedencies` GeoIP submodule.

### Changed

- Updated HTTP server configuration, garbage collection/timeouts, GeoIP handling, and default rate limit settings (GeoLocation disabled by default).

## [2024-08-16]

### Added

- Initial Go web server with JSON configuration, configurable logging, TLS certificates, `/growtopia/server_data.php` with `UbiServices_SDK` user-agent validation, rate limiting, 404 fallback, GeoIP lookup and country restrictions, and local `/cache` serving with CDN fallback.
