package server

import (
	"fmt"
	"sync"
	"time"
)

const (
	blacklistDuration     = 24 * time.Hour
	cleanupInterval       = 10 * time.Minute
	connectionIdleTimeout = 5 * time.Minute
	connectionRateWindow  = time.Second
)

// cacheEntry stores a typed value with an expiration timestamp.
type cacheEntry[T any] struct {
	value     T
	expiresAt time.Time
}

// connectionTracker tracks concurrent requests and recent request timestamps for one IP.
type connectionTracker struct {
	count      int
	timestamps []time.Time
	lastSeen   time.Time
	mu         sync.Mutex
}

// trackConnection enforces per-IP request rate (per second) and concurrent connection limits.
// It returns true if the request is allowed, or false with a reason when rejected.
func (s *Server) trackConnection(ip string, maxConnections, rateLimit int) (bool, string) {
	now := time.Now()
	cutoff := now.Add(-connectionRateWindow)

	value, _ := s.connections.LoadOrStore(ip, &connectionTracker{})
	tracker := value.(*connectionTracker)

	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	// Filter timestamps in place to avoid allocating a new slice on every request.
	kept := tracker.timestamps[:0]
	for _, ts := range tracker.timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	tracker.timestamps = kept
	tracker.lastSeen = now

	if len(tracker.timestamps) >= rateLimit {
		return false, fmt.Sprintf("Connection rate limit exceeded: %d/sec", rateLimit)
	}
	if tracker.count >= maxConnections {
		return false, fmt.Sprintf("Max concurrent connections exceeded: %d", maxConnections)
	}

	tracker.count++
	tracker.timestamps = append(tracker.timestamps, now)
	return true, ""
}

// releaseConnection decrements the active connection count for ip.
func (s *Server) releaseConnection(ip string) {
	value, exists := s.connections.Load(ip)
	if !exists {
		return
	}

	tracker := value.(*connectionTracker)
	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	if tracker.count > 0 {
		tracker.count--
	}
	tracker.lastSeen = time.Now()
}

// isBlacklisted reports whether ip is currently blacklisted.
// Expired entries are removed on lookup.
func (s *Server) isBlacklisted(ip string) bool {
	value, exists := s.ipBlacklist.Load(ip)
	if !exists {
		return false
	}

	entry, ok := value.(cacheEntry[bool])
	if !ok {
		s.ipBlacklist.Delete(ip)
		return false
	}
	if time.Now().After(entry.expiresAt) {
		s.ipBlacklist.Delete(ip)
		return false
	}
	return entry.value
}

// blacklistIP blocks ip for blacklistDuration.
func (s *Server) blacklistIP(ip string) {
	s.ipBlacklist.Store(ip, cacheEntry[bool]{
		value:     true,
		expiresAt: time.Now().Add(blacklistDuration),
	})
}

// cleanupExpiredEntries periodically evicts expired cache, blacklist, and idle connection records.
func (s *Server) cleanupExpiredEntries() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCleanup:
			return
		case now := <-ticker.C:
			s.evictExpired(now)
		}
	}
}

func (s *Server) evictExpired(now time.Time) {
	s.proxyCache.Range(func(key, value any) bool {
		if entry, ok := value.(cacheEntry[bool]); ok && now.After(entry.expiresAt) {
			s.proxyCache.Delete(key)
		}
		return true
	})

	s.ipBlacklist.Range(func(key, value any) bool {
		if entry, ok := value.(cacheEntry[bool]); ok && now.After(entry.expiresAt) {
			s.ipBlacklist.Delete(key)
		}
		return true
	})

	s.connections.Range(func(key, value any) bool {
		tracker, ok := value.(*connectionTracker)
		if !ok {
			s.connections.Delete(key)
			return true
		}

		tracker.mu.Lock()
		idle := tracker.count == 0 && now.Sub(tracker.lastSeen) > connectionIdleTimeout
		tracker.mu.Unlock()

		if idle {
			s.connections.Delete(key)
		}
		return true
	})
}
