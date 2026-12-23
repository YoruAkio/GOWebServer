package server

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/oschwald/geoip2-golang/v2"
	"github.com/yoruakio/gowebserver/logger"
)

const (
	geoLite2URL      = "https://raw.githubusercontent.com/YoruAkio/GOWebServer-Dependencies/main/GeoLite2-City.mmdb"
	defaultMMDBPath  = "mmdb/GOWebServer-Dependencies/GeoLite2-City.mmdb"
	legacyMMDBPath   = "mmdb/GOWebServer-Depedencies/GeoLite2-City.mmdb"
	geoDownloadLimit = 120 * time.Second
)

// progressWriter reports download progress at most once every 500ms.
type progressWriter struct {
	total      int64
	downloaded int64
	startTime  time.Time
	lastUpdate time.Time
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	n := len(p)
	pw.downloaded += int64(n)

	now := time.Now()
	complete := pw.total > 0 && pw.downloaded >= pw.total
	if now.Sub(pw.lastUpdate) < 500*time.Millisecond && !complete {
		return n, nil
	}

	downloadedMB := float64(pw.downloaded) / (1024 * 1024)
	elapsed := now.Sub(pw.startTime).Seconds()
	var speed float64
	if elapsed > 0 {
		speed = downloadedMB / elapsed
	}

	if pw.total > 0 {
		totalMB := float64(pw.total) / (1024 * 1024)
		progress := float64(pw.downloaded) / float64(pw.total) * 100
		logger.Infof("Downloading: %.2f/%.2f MB (%.1f%%) - %.2f MB/s",
			downloadedMB, totalMB, progress, speed)
	} else {
		logger.Infof("Downloading: %.2f MB - %.2f MB/s", downloadedMB, speed)
	}

	pw.lastUpdate = now
	return n, nil
}

// downloadGeoLite2DB fetches the GeoLite2-City database into a temporary file
// and atomically moves it into destPath on success.
func downloadGeoLite2DB(destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}

	client := &http.Client{Timeout: geoDownloadLimit}
	resp, err := client.Get(geoLite2URL)
	if err != nil {
		return fmt.Errorf("download GeoLite2 database: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with HTTP status %d", resp.StatusCode)
	}

	tmpPath := destPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}

	pw := &progressWriter{
		total:      resp.ContentLength,
		startTime:  time.Now(),
		lastUpdate: time.Now(),
	}

	_, copyErr := io.Copy(io.MultiWriter(out, pw), resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write database file: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close database file: %w", closeErr)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("finalize database file: %w", err)
	}
	return nil
}

// openGeoIPDB opens the GeoLite2-City database at mmdbPath.
func openGeoIPDB(mmdbPath string) (*geoip2.Reader, error) {
	return geoip2.Open(mmdbPath)
}
