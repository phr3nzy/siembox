package tenant

import (
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// RateLimiter enforces independent per-tenant byte-rate token buckets.
type RateLimiter struct {
	bytesPerSec rate.Limit
	burstBytes  int

	mu       sync.RWMutex
	limiters map[string]*rate.Limiter
}

// NewRateLimiter creates a per-tenant token bucket limiter configured with bytesPerSec and burstBytes.
func NewRateLimiter(bytesPerSec int64, burstBytes int64) *RateLimiter {
	if bytesPerSec <= 0 {
		bytesPerSec = 32 << 20
	}
	if burstBytes <= 0 {
		burstBytes = 64 << 20
	}
	burst := int(burstBytes)
	if int64(burst) != burstBytes || burst <= 0 {
		burst = math.MaxInt32
	}
	return &RateLimiter{
		bytesPerSec: rate.Limit(bytesPerSec),
		burstBytes:  burst,
		limiters:    make(map[string]*rate.Limiter),
	}
}

// Allow consumes n bytes from tenantID's bucket at now, returning false when burst/rate is exceeded.
func (r *RateLimiter) Allow(tenantID string, n int64, now time.Time) bool {
	if n <= 0 {
		return true
	}
	if n > int64(r.burstBytes) {
		return false
	}
	return r.limiterFor(tenantID).AllowN(now, int(n))
}

func (r *RateLimiter) limiterFor(tenantID string) *rate.Limiter {
	r.mu.RLock()
	lim, ok := r.limiters[tenantID]
	r.mu.RUnlock()
	if ok {
		return lim
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if lim, ok = r.limiters[tenantID]; ok {
		return lim
	}
	lim = rate.NewLimiter(r.bytesPerSec, r.burstBytes)
	r.limiters[tenantID] = lim
	return lim
}
