package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/yoruakio/gowebserver/config"
	"github.com/yoruakio/gowebserver/logger"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Logger = false
	cfg.EnableGeo = false
	s := newServer(cfg, t.TempDir(), false)
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func TestRootAndNotFound(t *testing.T) {
	s := newTestServer(t)

	resp, err := s.App().Test(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "Hello, World!" {
		t.Fatalf("GET / body = %q, want %q", string(body), "Hello, World!")
	}

	resp404, err := s.App().Test(httptest.NewRequest(http.MethodGet, "/missing", nil))
	if err != nil {
		t.Fatalf("GET /missing failed: %v", err)
	}
	defer resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /missing status = %d, want 404", resp404.StatusCode)
	}
}

func TestServerDataRoute(t *testing.T) {
	s := newTestServer(t)

	reqNoUA := httptest.NewRequest(http.MethodPost, "/growtopia/server_data.php", nil)
	respNoUA, err := s.App().Test(reqNoUA)
	if err != nil {
		t.Fatalf("POST server_data.php without UA failed: %v", err)
	}
	defer respNoUA.Body.Close()
	if respNoUA.StatusCode != http.StatusForbidden {
		t.Fatalf("status without UA = %d, want 403", respNoUA.StatusCode)
	}

	reqValid := httptest.NewRequest(http.MethodPost, "/growtopia/server_data.php", nil)
	reqValid.Header.Set("User-Agent", "UbiServices_SDK_2022.Release.9")
	respValid, err := s.App().Test(reqValid)
	if err != nil {
		t.Fatalf("POST server_data.php with valid UA failed: %v", err)
	}
	defer respValid.Body.Close()
	if respValid.StatusCode != http.StatusOK {
		t.Fatalf("status with valid UA = %d, want 200", respValid.StatusCode)
	}

	bodyBytes, _ := io.ReadAll(respValid.Body)
	body := string(bodyBytes)
	for _, want := range []string{
		"server|127.0.0.1",
		"port|17091",
		"loginurl|gt-login.vercel.app",
		"meta|default",
		"RTENDMARKERBS1001",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("response body missing %q:\n%s", want, body)
		}
	}
}

func TestResolveServerCDNAndBuildRedirectURL(t *testing.T) {
	if got := ResolveServerCDN("default"); got != "0098/181220260/" {
		t.Fatalf("ResolveServerCDN(default) = %q, want %q", got, "0098/181220260/")
	}
	if got := ResolveServerCDN(""); got != "0098/181220260/" {
		t.Fatalf("ResolveServerCDN('') = %q, want %q", got, "0098/181220260/")
	}
	if got := ResolveServerCDN("0098/999999999/"); got != "0098/999999999/" {
		t.Fatalf("ResolveServerCDN(custom) = %q", got)
	}
	if got := ResolveServerCDN("0098/181220260/cache/"); got != "0098/181220260/" {
		t.Fatalf("ResolveServerCDN(trailing /cache/) = %q, want %q", got, "0098/181220260/")
	}
	if got := ResolveServerCDN("0098/181220260/cache"); got != "0098/181220260/" {
		t.Fatalf("ResolveServerCDN(trailing /cache) = %q, want %q", got, "0098/181220260/")
	}

	cases := []struct {
		cdn     string
		reqPath string
		want    string
	}{
		{"default", "/cache/missing.rttex", "https://ubistatic-a.akamaihd.net/0098/181220260/cache/missing.rttex"},
		{"0098/181220260", "/cache/game/items.dat", "https://ubistatic-a.akamaihd.net/0098/181220260/cache/game/items.dat"},
		{"0098/181220260/", "/cache/audio/test.wav", "https://ubistatic-a.akamaihd.net/0098/181220260/cache/audio/test.wav"},
		{"0098/181220260/cache/", "/cache/missing.rttex", "https://ubistatic-a.akamaihd.net/0098/181220260/cache/missing.rttex"},
		{"https://cdn.example.com/gt/", "/cache/items.dat", "https://cdn.example.com/gt/cache/items.dat"},
		{"https://cdn.example.com/gt/cache/", "/cache/items.dat", "https://cdn.example.com/gt/cache/items.dat"},
	}

	for _, tc := range cases {
		if got := BuildCDNRedirectURL(tc.cdn, tc.reqPath); got != tc.want {
			t.Fatalf("BuildCDNRedirectURL(%q, %q) = %q, want %q", tc.cdn, tc.reqPath, got, tc.want)
		}
	}
}

func TestCacheServingRedirectAndTraversalBlock(t *testing.T) {
	s := newTestServer(t)

	localFile := filepath.Join(s.cacheDir, "cache", "data.json")
	if err := os.MkdirAll(filepath.Dir(localFile), 0755); err != nil {
		t.Fatalf("mkdir cache dir: %v", err)
	}
	if err := os.WriteFile(localFile, []byte(`{"ok":true}`), 0644); err != nil {
		t.Fatalf("write cache file: %v", err)
	}

	respLocal, err := s.App().Test(httptest.NewRequest(http.MethodGet, "/cache/data.json", nil))
	if err != nil {
		t.Fatalf("GET /cache/data.json failed: %v", err)
	}
	defer respLocal.Body.Close()
	if respLocal.StatusCode != http.StatusOK {
		t.Fatalf("local cache status = %d, want 200", respLocal.StatusCode)
	}
	if ct := respLocal.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("local cache Content-Type = %q, want application/json", ct)
	}
	if acao := respLocal.Header.Get("Access-Control-Allow-Origin"); acao != "*" {
		t.Fatalf("local cache Access-Control-Allow-Origin = %q, want *", acao)
	}
	localBody, _ := io.ReadAll(respLocal.Body)
	if string(localBody) != `{"ok":true}` {
		t.Fatalf("local cache body = %q", string(localBody))
	}

	// Burst requests above DefaultConnRateLimit (5/sec) should bypass DDoS/rate limits.
	for i := 0; i < DefaultConnRateLimit+3; i++ {
		respBurst, err := s.App().Test(httptest.NewRequest(http.MethodGet, "/cache/data.json", nil))
		if err != nil {
			t.Fatalf("burst cache request %d failed: %v", i, err)
		}
		respBurst.Body.Close()
		if respBurst.StatusCode != http.StatusOK {
			t.Fatalf("burst cache request %d status = %d, want 200", i, respBurst.StatusCode)
		}
	}

	respMissing, err := s.App().Test(httptest.NewRequest(http.MethodGet, "/cache/missing.rttex", nil))
	if err != nil {
		t.Fatalf("GET /cache/missing.rttex failed: %v", err)
	}
	defer respMissing.Body.Close()
	if respMissing.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("missing cache status = %d, want 301", respMissing.StatusCode)
	}
	wantLoc := "https://ubistatic-a.akamaihd.net/0098/181220260/cache/missing.rttex"
	if gotLoc := respMissing.Header.Get("Location"); gotLoc != wantLoc {
		t.Fatalf("missing cache Location = %q, want %q", gotLoc, wantLoc)
	}

	for _, badPath := range []string{
		"/cache/../../ssl/server.key",
		"/cache/../go.mod",
		"/cache/%2e%2e/go.mod",
		"/cache\\..\\go.mod",
	} {
		if _, ok := resolveCachePath(s.cacheDir, badPath); ok && !strings.Contains(badPath, "%2e%2e") {
			t.Fatalf("resolveCachePath(%q) should reject traversal", badPath)
		}
		if strings.Contains(badPath, "\\") {
			continue
		}
		respBad, err := s.App().Test(httptest.NewRequest(http.MethodGet, badPath, nil))
		if err != nil {
			t.Fatalf("GET %s failed: %v", badPath, err)
		}
		respBad.Body.Close()
		// Fiber/fasthttp normalizes raw ".." before routing (returning 404);
		// encoded traversal reaches handleCache and returns 403.
		if respBad.StatusCode != http.StatusForbidden && respBad.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 403 or 404", badPath, respBad.StatusCode)
		}
	}
}

func TestConnectionTrackingAndBlacklist(t *testing.T) {
	s := newTestServer(t)

	allowed, _ := s.trackConnection("203.0.113.10", 2, 2)
	if !allowed {
		t.Fatal("first connection should be allowed")
	}
	allowed, _ = s.trackConnection("203.0.113.10", 2, 2)
	if !allowed {
		t.Fatal("second connection should be allowed")
	}
	allowed, reason := s.trackConnection("203.0.113.10", 2, 2)
	if allowed {
		t.Fatal("third connection should exceed rate limit")
	}
	if !strings.Contains(reason, "rate limit") {
		t.Fatalf("unexpected reason: %q", reason)
	}
	s.releaseConnection("203.0.113.10")
	s.releaseConnection("203.0.113.10")

	s.blacklistIP("198.51.100.5")
	if !s.isBlacklisted("198.51.100.5") {
		t.Fatal("expected IP to be blacklisted")
	}
	if s.isBlacklisted("198.51.100.6") {
		t.Fatal("unexpected IP reported as blacklisted")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// Fiber's default remote IP in app.Test is 0.0.0.0.
	s.blacklistIP("0.0.0.0")
	resp, err := s.App().Test(req)
	if err != nil {
		t.Fatalf("blacklisted GET / failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("blacklisted IP status = %d, want 403", resp.StatusCode)
	}
}

func TestCircuitBreakerAndIsPublicIP(t *testing.T) {
	now := time.Now()
	cb := newCircuitBreaker(2, 5*time.Minute)
	cb.now = func() time.Time { return now }

	if cb.isOpen() {
		t.Fatal("breaker should start closed")
	}
	cb.recordFailure()
	if cb.isOpen() {
		t.Fatal("breaker should remain closed after 1 failure")
	}
	cb.recordFailure()
	if !cb.isOpen() {
		t.Fatal("breaker should open after reaching threshold")
	}

	now = now.Add(6 * time.Minute)
	if cb.isOpen() {
		t.Fatal("breaker should close after cooldown elapses")
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", false},
		{"::1", false},
		{"192.168.1.1", false},
		{"10.0.0.5", false},
		{"0.0.0.0", false},
		{"not-an-ip", false},
		{"8.8.8.8", true},
		{"2001:4860:4860::8888", true},
	}
	for _, tc := range cases {
		if got := isPublicIP(tc.ip); got != tc.want {
			t.Fatalf("isPublicIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func generateTestCert(t *testing.T, dir, prefix, keyType, commonName string, dnsNames []string) (certPath, keyPath string) {
	t.Helper()

	var (
		priv any
		pub  any
		err  error
	)
	switch keyType {
	case "ecdsa":
		key, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		priv, pub, err = key, &key.PublicKey, genErr
	case "rsa":
		key, genErr := rsa.GenerateKey(rand.Reader, 2048)
		priv, pub, err = key, &key.PublicKey, genErr
	default:
		t.Fatalf("unsupported keyType %q", keyType)
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", keyType, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func startLoopbackHTTPS(t *testing.T, s *Server) string {
	t.Helper()

	tlsCfg, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("buildTLSConfig failed: %v", err)
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	tlsLn := tls.NewListener(tcpLn, tlsCfg)

	done := make(chan error, 1)
	go func() {
		done <- s.App().Listener(tlsLn, fiber.ListenConfig{DisableStartupMessage: true})
	}()

	t.Cleanup(func() {
		_ = s.App().ShutdownWithTimeout(2 * time.Second)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = tlsLn.Close()
		}
	})

	return tcpLn.Addr().String()
}

func TestDualTLSCertLoadingAndFallback(t *testing.T) {
	dir := t.TempDir()
	primaryCert, primaryKey := generateTestCert(t, dir, "server", "ecdsa", "gtadr.yoruakio.xyz", []string{"gtadr.yoruakio.xyz"})
	legacyCert, legacyKey := generateTestCert(t, dir, "server.legacy", "rsa", "www.growtopia1.com", []string{"www.growtopia1.com", "www.growtopia2.com"})
	_, otherKey := generateTestCert(t, dir, "other", "rsa", "other.example", []string{"other.example"})

	t.Run("missing legacy pair warns and falls back to primary", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger.SetOutput(&logBuf)
		t.Cleanup(func() { logger.SetOutput(os.Stdout) })

		missingCert := filepath.Join(dir, "missing.legacy.crt")
		missingKey := filepath.Join(dir, "missing.legacy.key")

		s := newTestServer(t)
		s.certFile = primaryCert
		s.keyFile = primaryKey
		s.legacyCertFile = missingCert
		s.legacyKeyFile = missingKey
		s.cfg.LegacyHosts = []string{"www.growtopia1.com"}

		addr := startLoopbackHTTPS(t, s)
		if !strings.Contains(logBuf.String(), "WARN -") || !strings.Contains(logBuf.String(), "falling back to primary") {
			t.Fatalf("expected warning log for missing legacy pair, got %q", logBuf.String())
		}

		// Even with a legacyHosts SNI, primary cert is served when legacy pair is absent.
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			ServerName:         "www.growtopia1.com",
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("tls.Dial failed: %v", err)
		}
		defer conn.Close()

		gotCN := conn.ConnectionState().PeerCertificates[0].Subject.CommonName
		if gotCN != "gtadr.yoruakio.xyz" {
			t.Fatalf("got cert CN %q, want primary %q", gotCN, "gtadr.yoruakio.xyz")
		}

		// Confirm HTTPS HTTP/1.1 request succeeds through Fiber Listener.
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			Timeout: 3 * time.Second,
		}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("HTTPS GET / failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTPS GET / status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("half-present legacy pair fails startup", func(t *testing.T) {
		if _, err := loadTLSCerts(primaryCert, primaryKey, legacyCert, filepath.Join(dir, "nope.key"), nil); err == nil {
			t.Fatal("expected error when only legacy cert exists")
		}
		if _, err := loadTLSCerts(primaryCert, primaryKey, filepath.Join(dir, "nope.crt"), legacyKey, nil); err == nil {
			t.Fatal("expected error when only legacy key exists")
		}
	})

	t.Run("mismatched legacy cert and key fails startup", func(t *testing.T) {
		if _, err := loadTLSCerts(primaryCert, primaryKey, legacyCert, otherKey, nil); err == nil {
			t.Fatal("expected error for mismatched legacy cert/key")
		}
	})
}

func TestDualTLSCertSelection(t *testing.T) {
	dir := t.TempDir()
	primaryCert, primaryKey := generateTestCert(t, dir, "server", "ecdsa", "gtadr.yoruakio.xyz", []string{"gtadr.yoruakio.xyz"})
	legacyCert, legacyKey := generateTestCert(t, dir, "server.legacy", "rsa", "www.growtopia1.com", []string{"www.growtopia1.com", "www.growtopia2.com"})

	s := newTestServer(t)
	s.certFile = primaryCert
	s.keyFile = primaryKey
	s.legacyCertFile = legacyCert
	s.legacyKeyFile = legacyKey
	s.cfg.LegacyHosts = []string{"WWW.GROWTOPIA1.COM.", "www.growtopia2.com"}

	selector, err := loadTLSCerts(s.certFile, s.keyFile, s.legacyCertFile, s.legacyKeyFile, s.cfg.LegacyHosts)
	if err != nil {
		t.Fatalf("loadTLSCerts failed: %v", err)
	}

	t.Run("SNI matches legacyHosts", func(t *testing.T) {
		cert, err := selector.GetCertificate(&tls.ClientHelloInfo{
			ServerName:       "www.growtopia1.com",
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PKCS1WithSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate error: %v", err)
		}
		if cert.Leaf.Subject.CommonName != "www.growtopia1.com" {
			t.Fatalf("got CN %q, want legacy cert", cert.Leaf.Subject.CommonName)
		}
	})

	t.Run("signature scheme fallback selects legacy when primary incompatible", func(t *testing.T) {
		cert, err := selector.GetCertificate(&tls.ClientHelloInfo{
			ServerName:       "gtadr.yoruakio.xyz",
			SignatureSchemes: []tls.SignatureScheme{tls.PKCS1WithSHA256, tls.PSSWithSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate error: %v", err)
		}
		if cert.Leaf.Subject.CommonName != "www.growtopia1.com" {
			t.Fatalf("got CN %q, want legacy RSA cert for RSA-only client", cert.Leaf.Subject.CommonName)
		}

		// Primary ECDSA is chosen when the client supports ECDSA.
		certPrimary, err := selector.GetCertificate(&tls.ClientHelloInfo{
			ServerName:       "gtadr.yoruakio.xyz",
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PKCS1WithSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate error: %v", err)
		}
		if certPrimary.Leaf.Subject.CommonName != "gtadr.yoruakio.xyz" {
			t.Fatalf("got CN %q, want primary cert", certPrimary.Leaf.Subject.CommonName)
		}
	})

	t.Run("empty SNI defaults to primary when compatible and falls back when incompatible", func(t *testing.T) {
		certDefault, err := selector.GetCertificate(&tls.ClientHelloInfo{
			ServerName:       "",
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate error: %v", err)
		}
		if certDefault.Leaf.Subject.CommonName != "gtadr.yoruakio.xyz" {
			t.Fatalf("empty SNI compatible got CN %q, want primary", certDefault.Leaf.Subject.CommonName)
		}

		certFallback, err := selector.GetCertificate(&tls.ClientHelloInfo{
			ServerName:       "",
			SignatureSchemes: []tls.SignatureScheme{tls.PKCS1WithSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate error: %v", err)
		}
		if certFallback.Leaf.Subject.CommonName != "www.growtopia1.com" {
			t.Fatalf("empty SNI incompatible got CN %q, want legacy", certFallback.Leaf.Subject.CommonName)
		}
	})

	t.Run("live TLS handshake selects cert by SNI", func(t *testing.T) {
		addr := startLoopbackHTTPS(t, s)

		cases := []struct {
			sni    string
			wantCN string
		}{
			{"gtadr.yoruakio.xyz", "gtadr.yoruakio.xyz"},
			{"www.growtopia1.com", "www.growtopia1.com"},
			{"www.growtopia2.com", "www.growtopia1.com"},
			{"", "gtadr.yoruakio.xyz"},
		}
		for _, tc := range cases {
			conn, err := tls.Dial("tcp", addr, &tls.Config{
				ServerName:         tc.sni,
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("tls.Dial SNI=%q failed: %v", tc.sni, err)
			}
			gotCN := conn.ConnectionState().PeerCertificates[0].Subject.CommonName
			_ = conn.Close()
			if gotCN != tc.wantCN {
				t.Fatalf("SNI=%q got CN %q, want %q", tc.sni, gotCN, tc.wantCN)
			}
		}
	})
}
