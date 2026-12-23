package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/yoruakio/gowebserver/logger"
)

const (
	// DefaultLegacyCertFile is the default path for the optional legacy/PC TLS certificate.
	DefaultLegacyCertFile = "ssl/server.legacy.crt"

	// DefaultLegacyKeyFile is the default path for the optional legacy/PC TLS private key.
	DefaultLegacyKeyFile = "ssl/server.legacy.key"
)

// tlsCertSelector selects between a required primary certificate and an optional
// legacy certificate per TLS handshake based on SNI and client signature schemes.
type tlsCertSelector struct {
	primary     *tls.Certificate
	legacy      *tls.Certificate
	legacyHosts map[string]struct{}
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func loadKeyPairWithLeaf(certPath, keyPath string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse leaf certificate %q: %w", certPath, err)
		}
		cert.Leaf = leaf
	}
	return &cert, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// loadTLSCerts loads the required primary certificate pair and the optional legacy pair.
// If neither legacy file exists, it logs a warning and falls back to primary only.
// If only one legacy file exists or the pair does not match, an error is returned.
func loadTLSCerts(primaryCertPath, primaryKeyPath, legacyCertPath, legacyKeyPath string, legacyHosts []string) (*tlsCertSelector, error) {
	if _, err := os.Stat(primaryCertPath); err != nil {
		return nil, fmt.Errorf("primary TLS certificate %q unavailable: %w", primaryCertPath, err)
	}
	if _, err := os.Stat(primaryKeyPath); err != nil {
		return nil, fmt.Errorf("primary TLS key %q unavailable: %w", primaryKeyPath, err)
	}

	primary, err := loadKeyPairWithLeaf(primaryCertPath, primaryKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load primary TLS key pair (%q, %q): %w", primaryCertPath, primaryKeyPath, err)
	}
	logger.Infof("Loaded primary TLS certificate: %s (key: %s)", primaryCertPath, primaryKeyPath)

	selector := &tlsCertSelector{
		primary:     primary,
		legacyHosts: make(map[string]struct{}, len(legacyHosts)),
	}
	for _, host := range legacyHosts {
		if normalized := normalizeHost(host); normalized != "" {
			selector.legacyHosts[normalized] = struct{}{}
		}
	}

	legacyCertExists, err := fileExists(legacyCertPath)
	if err != nil {
		return nil, fmt.Errorf("stat legacy TLS certificate %q: %w", legacyCertPath, err)
	}
	legacyKeyExists, err := fileExists(legacyKeyPath)
	if err != nil {
		return nil, fmt.Errorf("stat legacy TLS key %q: %w", legacyKeyPath, err)
	}

	switch {
	case !legacyCertExists && !legacyKeyExists:
		logger.Warnf("Legacy TLS certificate pair not found (%s, %s); falling back to primary certificate only", legacyCertPath, legacyKeyPath)
	case legacyCertExists && !legacyKeyExists:
		return nil, fmt.Errorf("legacy TLS certificate %q exists but legacy key %q is missing", legacyCertPath, legacyKeyPath)
	case !legacyCertExists && legacyKeyExists:
		return nil, fmt.Errorf("legacy TLS key %q exists but legacy certificate %q is missing", legacyKeyPath, legacyCertPath)
	default:
		legacy, err := loadKeyPairWithLeaf(legacyCertPath, legacyKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load legacy TLS key pair (%q, %q): %w", legacyCertPath, legacyKeyPath, err)
		}
		selector.legacy = legacy
		logger.Infof("Loaded legacy TLS certificate: %s (key: %s)", legacyCertPath, legacyKeyPath)
	}

	return selector, nil
}

// GetCertificate selects the legacy or primary certificate for each ClientHello.
func (s *tlsCertSelector) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s.legacy == nil {
		return s.primary, nil
	}

	if hello != nil && hello.ServerName != "" {
		if _, match := s.legacyHosts[normalizeHost(hello.ServerName)]; match {
			return s.legacy, nil
		}
	}

	if hello != nil && len(hello.SignatureSchemes) > 0 {
		if !certSupportsSignatureSchemes(s.primary, hello.SignatureSchemes) &&
			certSupportsSignatureSchemes(s.legacy, hello.SignatureSchemes) {
			return s.legacy, nil
		}
	}

	return s.primary, nil
}

// TLSConfig builds a TLS configuration that selects certificates dynamically per connection
// while preserving HTTPS / HTTP/1.1 negotiation.
func (s *tlsCertSelector) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: s.GetCertificate,
	}
}

func certSupportsSignatureSchemes(cert *tls.Certificate, schemes []tls.SignatureScheme) bool {
	if len(schemes) == 0 {
		return true
	}

	var pub crypto.PublicKey
	if cert.Leaf != nil {
		pub = cert.Leaf.PublicKey
	} else if signer, ok := cert.PrivateKey.(crypto.Signer); ok {
		pub = signer.Public()
	} else {
		return false
	}

	switch key := pub.(type) {
	case *rsa.PublicKey:
		for _, scheme := range schemes {
			switch scheme {
			case tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1,
				tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
				return true
			}
		}
		return false
	case *ecdsa.PublicKey:
		for _, scheme := range schemes {
			switch key.Curve {
			case elliptic.P256():
				if scheme == tls.ECDSAWithP256AndSHA256 || scheme == tls.ECDSAWithSHA1 {
					return true
				}
			case elliptic.P384():
				if scheme == tls.ECDSAWithP384AndSHA384 {
					return true
				}
			case elliptic.P521():
				if scheme == tls.ECDSAWithP521AndSHA512 {
					return true
				}
			}
		}
		return false
	case ed25519.PublicKey:
		for _, scheme := range schemes {
			if scheme == tls.Ed25519 {
				return true
			}
		}
		return false
	default:
		return true
	}
}
