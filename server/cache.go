package server

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/yoruakio/gowebserver/logger"
)

var contentTypes = map[string]string{
	".ico":  "image/x-icon",
	".html": "text/html",
	".js":   "text/javascript",
	".json": "application/json",
	".css":  "text/css",
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".wav":  "audio/wav",
	".mp3":  "audio/mpeg",
	".svg":  "image/svg+xml",
	".pdf":  "application/pdf",
	".doc":  "application/msword",
}

// ResolveServerCDN returns DefaultServerCDN when raw is empty or "default".
// Otherwise it trims trailing slashes, strips a trailing "/cache" segment if
// present to prevent "/cache/cache/" redirect URLs, and ensures a trailing slash.
func ResolveServerCDN(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "default") {
		return DefaultServerCDN
	}

	trimmed = strings.TrimRight(trimmed, "/")
	if strings.HasSuffix(strings.ToLower(trimmed), "/cache") {
		trimmed = strings.TrimRight(trimmed[:len(trimmed)-len("/cache")], "/")
	}
	return trimmed + "/"
}

// BuildCDNRedirectURL constructs the redirect URL for a missing cache file without double slashes.
// If cdn begins with http:// or https://, it is used as the full base URL.
// Otherwise it is appended under https://ubistatic-a.akamaihd.net/.
func BuildCDNRedirectURL(cdn, reqPath string) string {
	resolved := ResolveServerCDN(cdn)
	cleanReq := strings.TrimLeft(path.Clean("/"+reqPath), "/")

	if strings.HasPrefix(resolved, "http://") || strings.HasPrefix(resolved, "https://") {
		return strings.TrimRight(resolved, "/") + "/" + cleanReq
	}
	return fmt.Sprintf("https://ubistatic-a.akamaihd.net/%s/%s", strings.Trim(resolved, "/"), cleanReq)
}

// resolveCachePath maps reqPath into baseDir (preserving the ./cache/cache/... layout)
// and rejects any path traversal attempt outside baseDir/cache.
func resolveCachePath(baseDir, reqPath string) (string, bool) {
	if strings.ContainsRune(reqPath, 0) || strings.Contains(reqPath, `\`) {
		return "", false
	}

	// Reject explicit parent-directory segments before cleaning so /cache/../x cannot slip through.
	for _, seg := range strings.Split(reqPath, "/") {
		if seg == ".." {
			return "", false
		}
	}

	cleaned := path.Clean("/" + reqPath)
	if cleaned != "/cache" && !strings.HasPrefix(cleaned, "/cache/") {
		return "", false
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", false
	}

	relTarget := filepath.FromSlash(strings.TrimPrefix(cleaned, "/"))
	absTarget, err := filepath.Abs(filepath.Join(absBase, relTarget))
	if err != nil {
		return "", false
	}

	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}

	return absTarget, true
}

func (s *Server) handleCache(c fiber.Ctx) error {
	reqPath := c.Path()
	// Check both the normalized Path and raw OriginalURL path segment so encoded traversal fails.
	rawPath := strings.SplitN(c.OriginalURL(), "?", 2)[0]
	if strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e%2e") {
		return c.Status(fiber.StatusForbidden).SendString("Access denied")
	}

	pathname, ok := resolveCachePath(s.cacheDir, reqPath)
	if !ok {
		return c.Status(fiber.StatusForbidden).SendString("Access denied")
	}

	info, err := os.Stat(pathname)
	if os.IsNotExist(err) {
		if s.cfg.Logger {
			logger.Infof("Connection from: %s | Fetching file from CDN: %s", c.IP(), reqPath)
		}
		return c.Redirect().Status(fiber.StatusMovedPermanently).To(BuildCDNRedirectURL(s.cdnURL, reqPath))
	}
	if err != nil {
		if s.cfg.Logger {
			logger.Errorf("Failed to stat file %s: %v", pathname, err)
		}
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to serve file")
	}
	if info.IsDir() {
		return c.Status(fiber.StatusForbidden).SendString("Access denied")
	}

	ext := strings.ToLower(filepath.Ext(pathname))
	if contentType, exists := contentTypes[ext]; exists {
		c.Set("Content-Type", contentType)
	}

	if err := c.SendFile(pathname); err != nil {
		if s.cfg.Logger {
			logger.Errorf("Failed to send file %s: %v", pathname, err)
		}
		return c.Status(fiber.StatusInternalServerError).SendString("Failed to serve file")
	}
	return nil
}
