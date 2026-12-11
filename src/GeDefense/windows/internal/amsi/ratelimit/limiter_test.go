// STATUS: DIAMANT VGT SUPREME
package ratelimit

import (
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func (clock *fakeClock) Now() time.Time { return clock.now }
func (clock *fakeClock) Advance(duration time.Duration) {
	clock.now = clock.now.Add(duration)
}

func TestBucketBurstThenRefill(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	bucket, err := NewBucket(10, 3)
	if err != nil {
		t.Fatalf("NewBucket: %v", err)
	}
	bucket.clock = clock.Now
	bucket.last = clock.now
	for index := 0; index < 3; index++ {
		if !bucket.Allow() {
			t.Fatalf("burst token %d denied", index)
		}
	}
	if bucket.Allow() {
		t.Fatal("fourth token in the same instant must be denied")
	}
	clock.Advance(100 * time.Millisecond) // 1 token at 10/s
	if !bucket.Allow() {
		t.Fatal("refilled token denied")
	}
	if bucket.Allow() {
		t.Fatal("over-consumed refilled token")
	}
	clock.Advance(10 * time.Second)
	if !bucket.Allow() {
		t.Fatal("capped refill denied a token")
	}
	if tokens := bucket.Tokens(); tokens > 3 {
		t.Fatalf("tokens exceeded burst: %v", tokens)
	}
}

func TestBucketRejectsInvalidParameters(t *testing.T) {
	if _, err := NewBucket(0, 1); err == nil {
		t.Fatal("zero rate accepted")
	}
	if _, err := NewBucket(1, 0); err == nil {
		t.Fatal("zero burst accepted")
	}
	if _, err := NewBucket(-1, 1); err == nil {
		t.Fatal("negative rate accepted")
	}
}

func TestKeyedIsolatesKeysAndStaysBounded(t *testing.T) {
	keyed, err := NewKeyed(10, 2, 4)
	if err != nil {
		t.Fatalf("NewKeyed: %v", err)
	}
	if !keyed.Allow(1) || !keyed.Allow(1) {
		t.Fatal("burst for key 1 denied")
	}
	if keyed.Allow(1) {
		t.Fatal("key 1 exceeded burst")
	}
	if !keyed.Allow(2) {
		t.Fatal("key 2 must have an independent bucket")
	}
	for key := uint32(3); key <= 20; key++ {
		keyed.Allow(key)
	}
	if size := keyed.Size(); size > 4 {
		t.Fatalf("keyed table exceeded bound: %d", size)
	}
}

func TestNilLimitersFailClosed(t *testing.T) {
	var bucket *Bucket
	if bucket.Allow() {
		t.Fatal("nil bucket allowed")
	}
	var keyed *Keyed
	if keyed.Allow(1) {
		t.Fatal("nil keyed limiter allowed")
	}
}
