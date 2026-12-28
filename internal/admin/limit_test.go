package admin

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	clock := time.Now()
	l := &limiter{fails: map[netip.Prefix]*failures{}, now: func() time.Time { return clock }}
	a := client("[2001:db8:1:2::3]:1")
	if a != client("[2001:db8:1:2:9::9]:2") || a == client("[2001:db8:1:3::3]:1") || client("[::ffff:192.0.2.1]:1") != client("192.0.2.1:2") {
		t.Error("wrong client")
	}
	for i := range maxFailures {
		if l.blocked(a) {
			t.Fatalf("blocked after %d", i)
		}
		l.failed(a)
	}
	if !l.blocked(a) || l.blocked(client("192.0.2.1:1")) {
		t.Error("wrong client blocked")
	}
	clock = clock.Add(failureSpan)
	if l.blocked(a) {
		t.Error("blocked forever")
	}
}
