package server

import (
	"net/netip"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/compress"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/yoruakio/gowebserver/logger"
)

func (s *Server) registerMiddleware() {
	// Recover runs first so panics in custom middleware are caught.
	s.app.Use(recover.New())

	s.app.Use(func(c fiber.Ctx) error {
		if s.cfg.Logger {
			logger.Infof("[%s] %s %s", c.IP(), c.Method(), c.Path())
		}
		return c.Next()
	})

	// Serve cache files before security middleware; Growtopia clients fetch
	// many assets in parallel and would trip the DDoS/rate limits.
	s.app.Use(func(c fiber.Ctx) error {
		if strings.HasPrefix(c.Path(), "/cache") {
			c.Set("Access-Control-Allow-Origin", "*")
			return s.handleCache(c)
		}
		return c.Next()
	})

	// Reject already-blacklisted IPs before CORS, compression, or limiter work.
	s.app.Use(func(c fiber.Ctx) error {
		if s.isBlacklisted(c.IP()) {
			return c.Status(fiber.StatusForbidden).SendString("Your IP has been blacklisted due to suspicious activity.")
		}
		return c.Next()
	})

	s.app.Use(func(c fiber.Ctx) error {
		ip := c.IP()
		allowed, reason := s.trackConnection(ip, DefaultMaxConnections, DefaultConnRateLimit)
		if !allowed {
			if s.cfg.Logger {
				logger.Infof("DDoS protection triggered for IP %s: %s", ip, reason)
			}
			s.blacklistIP(ip)
			return c.Status(fiber.StatusTooManyRequests).SendString("Too many connections")
		}

		defer s.releaseConnection(ip)
		return c.Next()
	})

	s.app.Use(cors.New())
	s.app.Use(compress.New())
	s.app.Use(limiter.New(limiter.Config{
		Max:        s.cfg.RateLimit,
		Expiration: time.Duration(s.cfg.RateLimitDuration) * time.Minute,
		LimitReached: func(c fiber.Ctx) error {
			if s.cfg.Logger {
				logger.Infof("IP %s is rate limited", c.IP())
			}
			s.blacklistIP(c.IP())
			return c.Status(fiber.StatusTooManyRequests).SendString("Too many requests, please try again later.")
		},
	}))

	s.app.Use(func(c fiber.Ctx) error {
		ip := c.IP()
		isProxy, err := s.checkProxy(ip)
		if err != nil && s.cfg.Logger {
			logger.Errorf("Error checking proxy for IP %s: %v", ip, err)
		}
		if isProxy {
			if s.cfg.Logger {
				logger.Warnf("Proxy detected: %s", ip)
			}
			s.blacklistIP(ip)
			return c.Status(fiber.StatusForbidden).SendString("Access denied: Proxy detected")
		}
		return c.Next()
	})

	s.app.Use(s.geoIPMiddleware)
}

func (s *Server) geoIPMiddleware(c fiber.Ctx) error {
	if !s.cfg.EnableGeo || s.geoDB == nil {
		return c.Next()
	}

	addr, err := netip.ParseAddr(c.IP())
	if err != nil {
		if s.cfg.Logger {
			logger.Errorf("Invalid IP address: %s", c.IP())
		}
		return c.Status(fiber.StatusBadRequest).SendString("Invalid IP address")
	}

	record, err := s.geoDB.City(addr)
	if err != nil {
		if s.cfg.Logger {
			logger.Errorf("GeoIP lookup failed for IP %s: %v", c.IP(), err)
		}
		return c.Next()
	}

	if !record.HasData() {
		return c.Next()
	}

	if s.cfg.Logger {
		logger.Infof("IP: %s, Country: %s, City: %s", c.IP(), record.Country.Names.English, record.City.Names.English)
	}

	if len(s.trustedRegions) > 0 {
		code := strings.ToUpper(record.Country.ISOCode)
		if _, allowed := s.trustedRegions[code]; !allowed {
			return c.Status(fiber.StatusForbidden).SendString("Access denied: Region not allowed")
		}
	}

	return c.Next()
}

func (s *Server) registerRoutes() {
	s.app.Get("/", func(c fiber.Ctx) error {
		return c.SendString("Hello, World!")
	})

	s.app.Post("/growtopia/server_data.php", func(c fiber.Ctx) error {
		userAgent := c.Get("User-Agent")
		if userAgent == "" || !strings.Contains(userAgent, "UbiServices_SDK") {
			return c.SendStatus(fiber.StatusForbidden)
		}
		return c.SendString(s.serverData)
	})

	s.app.Use(func(c fiber.Ctx) error {
		return c.Status(fiber.StatusNotFound).SendString("404 Not Found")
	})
}
