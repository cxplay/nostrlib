package dht

import (
	"sync"
	"time"
)

const (
	minRequestTimeout = 500 * time.Millisecond
	maxRequestTimeout = 5 * time.Second
)

// rttEstimator derives the request timeout from observed round trips, like
// TCP and nostrline: estimated RTT plus four deviations, clamped to
// [minRequestTimeout, maxRequestTimeout]. Unresponsive nodes then cost about
// as much as a typical reply instead of a fixed worst-case timeout.
type rttEstimator struct {
	mu        sync.Mutex
	estimated time.Duration
	deviation time.Duration
}

func newRTTEstimator() *rttEstimator {
	return &rttEstimator{estimated: minRequestTimeout}
}

func (r *rttEstimator) timeout() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.timeoutLocked()
}

func (r *rttEstimator) timeoutLocked() time.Duration {
	return min(r.estimated+4*r.deviation, maxRequestTimeout)
}

func (r *rttEstimator) sample(rtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// A single late reply must not inflate the timeout of every later request.
	if rtt > 2*r.timeoutLocked() {
		return
	}
	// Clamp instead of dropping fast replies so the estimate can recover after
	// a spike. alpha = 1/8 and beta = 1/4, as in TCP.
	rtt = min(max(rtt, minRequestTimeout), maxRequestTimeout)
	estimated := r.estimated - r.estimated/8 + rtt/8
	diff := rtt - estimated
	if diff < 0 {
		diff = -diff
	}
	r.deviation = r.deviation - r.deviation/4 + diff/4
	r.estimated = estimated
}
