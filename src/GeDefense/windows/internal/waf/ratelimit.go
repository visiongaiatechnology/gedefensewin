// STATUS: DIAMANT VGT SUPREME
package waf

import (
	"sync"
	"time"
)

const limiterShards = 64

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type limiterShard struct {
	mu       sync.Mutex
	buckets  map[string]tokenBucket
	overflow tokenBucket
	lastGC   time.Time
}

// shardedLimiter enforces bounded, per-peer-IP token-bucket rate limits.
// It never keys on spoofable Host or X-Forwarded-For headers.
type shardedLimiter struct {
	maxPerShard int
	shards      [limiterShards]limiterShard
}

func newShardedLimiter(maxTracked int) *shardedLimiter {
	perShard := (maxTracked + limiterShards - 1) / limiterShards
	if perShard < 16 {
		perShard = 16
	}
	lim := &shardedLimiter{maxPerShard: perShard}
	now := time.Now()
	for i := range lim.shards {
		lim.shards[i].buckets = make(map[string]tokenBucket, perShard)
		lim.shards[i].lastGC = now
	}
	return lim
}

func (l *shardedLimiter) allow(key string, ratePerMin, burst int, now time.Time) bool {
	if l == nil || ratePerMin <= 0 || burst <= 0 {
		return false
	}
	rate := float64(ratePerMin) / 60.0
	bCap := float64(burst)
	shard := &l.shards[fnvShard(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	bucket, ok := shard.buckets[key]
	if !ok {
		if len(shard.buckets) >= l.maxPerShard {
			if now.Sub(shard.lastGC) >= 30*time.Second {
				gcShard(shard, now, 5*time.Minute)
			}
			if len(shard.buckets) >= l.maxPerShard {
				return takeToken(&shard.overflow, rate, bCap, now)
			}
		}
		bucket = tokenBucket{tokens: bCap, last: now}
	}
	allowed := takeToken(&bucket, rate, bCap, now)
	shard.buckets[key] = bucket
	if now.Sub(shard.lastGC) >= 2*time.Minute {
		gcShard(shard, now, 15*time.Minute)
	}
	return allowed
}

func takeToken(b *tokenBucket, rate, burst float64, now time.Time) bool {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func gcShard(shard *limiterShard, now time.Time, maxIdle time.Duration) {
	cutoff := now.Add(-maxIdle)
	for k, v := range shard.buckets {
		if v.last.Before(cutoff) {
			delete(shard.buckets, k)
		}
	}
	shard.lastGC = now
}

func fnvShard(key string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return h % limiterShards
}
