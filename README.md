<div align="center">

# Go Web Server

A fast, lightweight HTTPS web server for Growtopia private servers, written in Go.

</div>

## Features

- HTTPS server with TLS support and graceful shutdown
- Handles `/growtopia/server_data.php` requests with `UbiServices_SDK` user-agent verification
- Built-in DDoS protection with rate limiting, per-IP connection tracking, and temporary blacklisting
- Proxy detection with caching and a circuit breaker
- Local `/cache` file serving with path-traversal protection and CDN redirect fallback
- Optional GeoLite2 country filtering with automatic database download

## Build and run

### Pre-built binaries

Download the archive for your operating system from the [releases page](https://github.com/yoruakio/GOWebServer/releases):

- **Windows**: `GOWebServer-windows-amd64.zip`
- **Linux**: `GOWebServer-linux-amd64.zip`
- **macOS**: `GOWebServer-darwin-amd64.zip`

Extract the archive and run the executable.

### Build from source

Requirements:

- [Go](https://go.dev/dl/) 1.26 or newer

```bash
git clone https://github.com/yoruakio/GOWebServer.git
cd GOWebServer
go build -trimpath -o GOWebServer .
./GOWebServer
```

Check the binary version without starting the server:

```bash
./GOWebServer --version
```

Run the test suite:

```bash
go test -race ./...
```

> [!NOTE]
> **OS-level DDoS protection (optional, Linux only)**
>
> The server includes application-layer DDoS protection (rate limiting and concurrent connection limits). For additional network-layer filtering against SYN floods, invalid packets, and ICMP floods, run:
> ```bash
> sudo ./scripts/setup-ddos-protection.sh
> ```

## Configuration

If `config.json` does not exist on startup, the server creates one with default values:

```json
{
    "host": "127.0.0.1",
    "port": "17091",
    "loginUrl": "default",
    "serverCdn": "default",
    "serverMeta": "",
    "isLogging": true,
    "rateLimit": 300,
    "rateLimitDuration": 5,
    "trustedRegions": [
        "ID",
        "SG",
        "MY"
    ],
    "enableGeo": false,
    "legacyCert": "ssl/server.legacy.crt",
    "legacyKey": "ssl/server.legacy.key",
    "legacyHosts": []
}
```

| Field | Default | Description |
| --- | --- | --- |
| `host` | `"127.0.0.1"` | ENet server host returned by `/growtopia/server_data.php`. |
| `port` | `"17091"` | ENet server port (`1` to `65535`). |
| `loginUrl` | `"default"` | Login URI for clients. `"default"` resolves to `gt-login.vercel.app`. |
| `serverCdn` | `"default"` | CDN path or full base URL for missing `/cache` files. `"default"` resolves to `0098/181220260/` (Growtopia 5.63). |
| `serverMeta` | `""` | Meta value sent in `server_data.php`. Empty string sends `default`. |
| `isLogging` | `true` | Enables request and security event logs. |
| `rateLimit` | `300` | Maximum requests allowed per IP inside one rate-limit window. |
| `rateLimitDuration` | `5` | Rate-limit window length in minutes. |
| `enableGeo` | `false` | Enables GeoLite2 country filtering. |
| `trustedRegions` | `["ID", "SG", "MY"]` | Allowed ISO 3166-1 alpha-2 country codes when `enableGeo` is `true`. |
| `legacyCert` | `"ssl/server.legacy.crt"` | Optional legacy/PC TLS certificate path (used with `legacyKey`). |
| `legacyKey` | `"ssl/server.legacy.key"` | Optional legacy/PC TLS private key path (used with `legacyCert`). |
| `legacyHosts` | `[]` | SNI hostnames that always receive the legacy TLS certificate (for example `["www.growtopia1.com", "www.growtopia2.com"]`). |

When both `ssl/server.legacy.crt` and `ssl/server.legacy.key` exist, the server selects per connection on `:443` using SNI matching against `legacyHosts`, then client signature-scheme compatibility, defaulting to the primary pair (`ssl/server.crt` and `ssl/server.key`). If neither legacy file exists, startup logs a warning and serves the primary certificate only. If only one legacy file exists or the key does not match the certificate, startup fails.

## Contact

- Discord: [@yoruakio](https://discord.com/users/919841186246692886)
- Telegram: [@yoruakio](https://t.me/yoruakio)

## Contributing

Contributions are welcome. Fork the repository and open a pull request.

## License

GOWebServer is licensed under the MIT License. See [LICENSE](LICENSE) for details.
