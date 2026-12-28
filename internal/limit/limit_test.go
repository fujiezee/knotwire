package limit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	clock := time.Now()
	l := New[string](func() time.Time { return clock })
	const a = "a"
	for i := range maxFailures {
		if !l.Begin(a) {
			t.Fatalf("blocked after %d", i)
		}
	}
	if l.Begin(a) || !l.Begin("b") {
		t.Error("wrong client blocked")
	}
	l.Passed(a)
	if !l.Begin(a) || l.Begin(a) {
		t.Error("a passed attempt counts")
	}
	clock = clock.Add(failureSpan)
	if !l.Begin(a) {
		t.Error("blocked forever")
	}
}
