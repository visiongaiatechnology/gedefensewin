// STATUS: DIAMANT VGT SUPREME
// Package ratelimit implements the bounded token buckets that keep a hostile
// local process from turning the AMSI broker into a CPU or log sink. Limiters
// are plain structs without package-level state, so parallel brokers in tests
// cannot influence each other.
package ratelimit

import (
	"errors"
	"sync"
	"time"
)

// maxClockStep bounds a single refill computation so a wall-clock jump cannot
// mint an arbitrary number of tokens at once (burst still caps the bucket).
const maxClockStep = 5 * time.Second

// Bucket is a token bucket with an injectable clock.
type Bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	clock  func() time.Time
}

// NewBucket validates the rate and burst and returns a full bucket.
func NewBucket(ratePerSecond float64, burst int) (*Bucket, error) {
	if ratePerSecond <= 0 || ratePerSecond > 1_000_000 {
		return nil, errors.New("ratelimit: rate must be in (0, 1000000]")
	}
	if burst < 1 || burst > 1_000_000 {
		return nil, errors.New("ratelimit: burst must be in [1, 1000000]")
	}
	clock := time.Now
	return &Bucket{
		rate:   ratePerSecond,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   clock(),
		clock:  clock,
	}, nil
}

// Allow consumes one token if available.
func (bucket *Bucket) Allow() bool {
	if bucket == nil {
		return false
	}
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	now := bucket.clock()
	elapsed := now.Sub(bucket.last)
	if elapsed > maxClockStep {
		elapsed = maxClockStep
	}
	if elapsed > 0 {
		bucket.tokens += elapsed.Seconds() * bucket.rate
		if bucket.tokens > bucket.burst {
			bucket.tokens = bucket.burst
		}
	}
	bucket.last = now
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

// Tokens returns the currently available token count (test/diagnostics aid).
func (bucket *Bucket) Tokens() float64 {
	if bucket == nil {
		return 0
	}
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	return bucket.tokens
}

type entry struct {
	bucket   *Bucket
	lastSeen time.Time
}

// Keyed is a bounded per-key token bucket table. Unknown keys beyond the hard
// table bound evict the least recently seen key, so a hostile process can never
// grow broker memory by rotating identities.
type Keyed struct {
	mu        sync.Mutex
	rate      float64
	burst     int
	maxKeys   int
	entries   map[uint32]*entry
	lastSweep time.Time
	clock     func() time.Time
}

// NewKeyed validates the parameters and returns an empty keyed limiter.
func NewKeyed(ratePerSecond float64, burst, maxKeys int) (*Keyed, error) {
	if ratePerSecond <= 0 || ratePerSecond > 1_000_000 {
		return nil, errors.New("ratelimit: keyed rate must be in (0, 1000000]")
	}
	if burst < 1 || burst > 1_000_000 {
		return nil, errors.New("ratelimit: keyed burst must be in [1, 1000000]")
	}
	if maxKeys < 1 || maxKeys > 65536 {
		return nil, errors.New("ratelimit: maxKeys must be in [1, 65536]")
	}
	clock := time.Now
	return &Keyed{
		rate:      ratePerSecond,
		burst:     burst,
		maxKeys:   maxKeys,
		entries:   make(map[uint32]*entry, maxKeys),
		lastSweep: clock(),
		clock:     clock,
	}, nil
}

// Allow consumes one token for key.
func (keyed *Keyed) Allow(key uint32) bool {
	if keyed == nil {
		return false
	}
	keyed.mu.Lock()
	defer keyed.mu.Unlock()
	now := keyed.clock()
	keyed.sweepLocked(now)
	item, exists := keyed.entries[key]
	if !exists {
		if len(keyed.entries) >= keyed.maxKeys {
			keyed.evictOldestLocked()
		}
		bucket, err := NewBucket(keyed.rate, keyed.burst)
		if err != nil {
			return false
		}
		bucket.clock = keyed.clock
		bucket.last = now
		bucket.tokens = float64(keyed.burst)
		item = &entry{bucket: bucket}
		keyed.entries[key] = item
	}
	item.lastSeen = now
	return item.bucket.Allow()
}

// Size reports the tracked key count (test/diagnostics aid).
func (keyed *Keyed) Size() int {
	if keyed == nil {
		return 0
	}
	keyed.mu.Lock()
	defer keyed.mu.Unlock()
	return len(keyed.entries)
}

// sweepLocked drops keys that have been idle for a minute. The sweep is
// amortized (at most once per 10 seconds) so the hot path stays O(1).
func (keyed *Keyed) sweepLocked(now time.Time) {
	if now.Sub(keyed.lastSweep) < 10*time.Second {
		return
	}
	keyed.lastSweep = now
	for key, item := range keyed.entries {
		if now.Sub(item.lastSeen) > time.Minute {
			delete(keyed.entries, key)
		}
	}
}

func (keyed *Keyed) evictOldestLocked() {
	var oldestKey uint32
	var oldest time.Time
	first := true
	for key, item := range keyed.entries {
		if first || item.lastSeen.Before(oldest) {
			oldestKey = key
			oldest = item.lastSeen
			first = false
		}
	}
	if !first {
		delete(keyed.entries, oldestKey)
	}
}
