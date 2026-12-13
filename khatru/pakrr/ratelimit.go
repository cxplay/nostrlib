package pakrr

import (
	"math"
	"sync"
	"time"
)

// RateLimitConfig configures per-IP token buckets. A nil Config.RateLimit
// disables rate limiting.
type RateLimitConfig struct {
	// HTTPRequestsPerSecond applies to every pakrr HTTP request. Zero uses 2.
	HTTPRequestsPerSecond float64
	// HTTPBurst is the HTTP bucket size. Zero uses the request rate.
	HTTPBurst int

	// UserDHTOperationsPerSecond applies when a request makes the gateway
	// contact the DHT: PUT publishes and GET cache misses or NetworkOnly
	// requests. Zero uses 2.
	UserDHTOperationsPerSecond float64
	// UserDHTOperationsBurst is the user DHT bucket size. Zero uses the rate.
	UserDHTOperationsBurst int

	// IncomingDHTOperationsPerSecond applies to inbound DHT queries. Zero uses
	// 2.
	IncomingDHTOperationsPerSecond float64
	// IncomingDHTOperationsBurst is the inbound DHT bucket size. Zero uses the
	// rate.
	IncomingDHTOperationsBurst int
}

func (c *RateLimitConfig) normalized() *RateLimitConfig {
	out := *c
	if out.HTTPRequestsPerSecond <= 0 {
		out.HTTPRequestsPerSecond = 2
	}
	if out.HTTPBurst <= 0 {
		out.HTTPBurst = burstFor(out.HTTPRequestsPerSecond)
	}
	if out.UserDHTOperationsPerSecond <= 0 {
		out.UserDHTOperationsPerSecond = 2
	}
	if out.UserDHTOperationsBurst <= 0 {
		out.UserDHTOperationsBurst = burstFor(out.UserDHTOperationsPerSecond)
	}
	if out.IncomingDHTOperationsPerSecond <= 0 {
		out.IncomingDHTOperationsPerSecond = 2
	}
	if out.IncomingDHTOperationsBurst <= 0 {
		out.IncomingDHTOperationsBurst = burstFor(out.IncomingDHTOperationsPerSecond)
	}
	return &out
}

func burstFor(rate float64) int {
	n := int(math.Ceil(rate))
	if n < 1 {
		return 1
	}
	return n
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type ipRateLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	entries  map[string]*tokenBucket
	lastGC   time.Time
	maxItems int
}

func newIPRateLimiter(rate float64, burst int) *ipRateLimiter {
	if rate <= 0 {
		rate = 2
	}
	if burst <= 0 {
		burst = burstFor(rate)
	}
	return &ipRateLimiter{
		rate:     rate,
		burst:    float64(burst),
		entries:  make(map[string]*tokenBucket),
		lastGC:   time.Now(),
		maxItems: 10000,
	}
}

func (l *ipRateLimiter) allow(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.entries[ip]
	if b == nil {
		b = &tokenBucket{tokens: l.burst, last: now}
		l.entries[ip] = b
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		l.gcLocked(now)
		return true
	}
	l.gcLocked(now)
	return false
}

func (l *ipRateLimiter) gcLocked(now time.Time) {
	if len(l.entries) <= l.maxItems || now.Sub(l.lastGC) < time.Minute {
		return
	}
	l.lastGC = now
	for ip, b := range l.entries {
		if now.Sub(b.last) > 10*time.Minute {
			delete(l.entries, ip)
		}
	}
}
