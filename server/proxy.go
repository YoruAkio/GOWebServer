package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/yoruakio/gowebserver/logger"
)

const (
	proxyCacheTTL          = time.Hour
	proxyCheckRetries      = 3
	proxyRetryDelay        = time.Second
	circuitBreakerLimit    = 5
	circuitBreakerCooldown = 5 * time.Minute
)

// IPAPIResponse models the subset of fields returned by ip-api.com.
type IPAPIResponse struct {
	Query       string  `json:"query"`
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"region"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Zip         string  `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
	Reverse     string  `json:"reverse"`
	Mobile      bool    `json:"mobile"`
	Proxy       bool    `json:"proxy"`
	Hosting     bool    `json:"hosting"`
}

// circuitBreaker pauses external proxy lookups after repeated failures
// until a cooldown window elapses, without spawning timer goroutines.
type circuitBreaker struct {
	mu        sync.Mutex
	failures  int
	threshold int
	cooldown  time.Duration
	openUntil time.Time
	now       func() time.Time
}

func newCircuitBreaker(threshold int, cooldown time.Duration) *circuitBreaker {
	return &circuitBreaker{
		threshold: threshold,
		cooldown:  cooldown,
		now:       time.Now,
	}
}

func (cb *circuitBreaker) isOpen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.openUntil.IsZero() {
		return false
	}
	if cb.now().Before(cb.openUntil) {
		return true
	}

	// Cooldown elapsed: close the breaker and reset consecutive failure count.
	cb.openUntil = time.Time{}
	cb.failures = 0
	logger.Info("Circuit breaker closed, resuming proxy checks")
	return false
}

func (cb *circuitBreaker) recordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failures++
	if cb.failures >= cb.threshold && cb.openUntil.IsZero() {
		cb.openUntil = cb.now().Add(cb.cooldown)
		logger.Warn("Circuit breaker opened due to repeated proxy check failures")
	}
}

func (cb *circuitBreaker) recordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failures = 0
}

// isPublicIP reports whether ipStr is a valid globally routable IP address.
func isPublicIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsLoopback() &&
		!addr.IsPrivate() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast() &&
		!addr.IsMulticast() &&
		!addr.IsUnspecified()
}

// checkProxy checks whether ip is a known proxy, caching results for proxyCacheTTL.
// Non-public IPs and requests made while the circuit breaker is open return false, nil.
func (s *Server) checkProxy(ip string) (bool, error) {
	if !isPublicIP(ip) {
		return false, nil
	}
	if s.breaker.isOpen() {
		return false, nil
	}

	if cached, found := s.proxyCache.Load(ip); found {
		if entry, ok := cached.(cacheEntry[bool]); ok && time.Now().Before(entry.expiresAt) {
			return entry.value, nil
		}
		s.proxyCache.Delete(ip)
	}

	var lastErr error
	for attempt := 0; attempt < proxyCheckRetries; attempt++ {
		isProxy, err := s.fetchProxyStatus(ip)
		if err == nil {
			s.breaker.recordSuccess()
			s.proxyCache.Store(ip, cacheEntry[bool]{
				value:     isProxy,
				expiresAt: time.Now().Add(proxyCacheTTL),
			})
			return isProxy, nil
		}
		lastErr = err
		if attempt < proxyCheckRetries-1 {
			time.Sleep(proxyRetryDelay)
		}
	}

	s.breaker.recordFailure()
	return false, fmt.Errorf("proxy check failed after %d attempts: %w", proxyCheckRetries, lastErr)
}

func (s *Server) fetchProxyStatus(ip string) (bool, error) {
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=proxy", ip)
	resp, err := s.httpClient.Get(url)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected status code %d from proxy API", resp.StatusCode)
	}

	var result IPAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, err
	}
	return result.Proxy, nil
}
