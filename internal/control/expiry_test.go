package control

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestExpiry(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	clock := time.Now()
	s.now = func() time.Time { return clock }
	a, _ := join(t, s, "a", 1)
	b, _ := join(t, s, "b", 2)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sync := func(token string) (int, error) {
		r, err := s.Sync(token, proto.SyncRequest{Filters: true})
		return len(r.Peers), err
	}
	check := func(what, token string, peers int, want error) {
		t.Helper()
		n, err := sync(token)
		if n != peers || !errors.Is(err, want) {
			t.Errorf("%s: %d peers, %v", what, n, err)
		}
		if _, err := s.Authenticate(token); !errors.Is(err, want) {
			t.Errorf("%s: relay says %v", what, err)
		}
	}
	later := func(days int) { clock = clock.Add(time.Duration(days) * day) }

	check("new", a.Token, 1, nil)
	later(89)
	check("a in time", a.Token, 1, nil)
	later(1) // b has now been idle for 90 days
	check("a without b", a.Token, 0, nil)
	check("idle", b.Token, 0, ErrExpired)
	check("idle, second try", b.Token, 0, ErrExpired)
	must(s.Renew("b", 0, false))
	check("renewed", b.Token, 1, nil)
	check("a with b again", a.Token, 1, nil)

	later(89)
	check("a, day 179", a.Token, 1, nil)
	later(1)
	check("a, day 180", a.Token, 0, ErrExpired)
	must(s.Renew("a", 5*day, false))
	later(4)
	check("a, shorter renewal", a.Token, 0, nil) // b is idle again
	later(1)
	check("a, shorter renewal over", a.Token, 0, ErrExpired)

	must(s.Renew("a", 0, true))
	later(3000)
	check("never expires", a.Token, 0, nil)
	if err := s.Renew("nobody", 0, false); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

// Networks from before this feature must not lose devices after an update.
func TestExpiryOfOlderNetworks(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	clock := time.Now()
	s.now = func() time.Time { return clock }
	if err := s.SetPolicy(func(p *Policy) { *p = Policy{} }); err != nil {
		t.Fatal(err)
	}
	a, _ := join(t, s, "a", 1)
	if b, _ := os.ReadFile(s.path()); strings.Contains(string(b), "expires\": \"0001") || strings.Contains(string(b), "policy") {
		t.Errorf("not the older format: %s", b)
	}
	in := func(d time.Duration) error {
		clock = clock.Add(d)
		_, err := s.Sync(a.Token, proto.SyncRequest{Filters: true})
		return err
	}
	if err := in(5000 * day); err != nil {
		t.Error(err)
	}
	if err := s.SetPolicy(func(p *Policy) { *p = Policy{Life: day, Idle: 2 * day} }); err != nil {
		t.Fatal(err)
	}
	if err := in(day + time.Hour); err != nil {
		t.Errorf("the new life applies to an existing device: %v", err)
	}
	if err := in(2 * day); !errors.Is(err, ErrExpired) {
		t.Errorf("idle limit: %v", err)
	}
}
