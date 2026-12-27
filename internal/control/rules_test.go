package control

import (
	"errors"
	"slices"
	"testing"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestRules(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	tokens := map[string]string{}
	add := func(name string, n byte) {
		t.Helper()
		r, err := join(t, s, name, n)
		if err != nil {
			t.Fatal(err)
		}
		tokens[name] = r.Token
	}
	view := func(name string, filters bool) (peers []string, a proto.Access) {
		t.Helper()
		r, err := s.Sync(tokens[name], proto.SyncRequest{Filters: filters})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range r.Peers {
			peers = append(peers, p.Name)
		}
		return peers, r.Access
	}
	check := func(name string, want ...string) proto.Access {
		t.Helper()
		peers, a := view(name, true)
		if !slices.Equal(peers, want) {
			t.Errorf("%s sees %v, want %v", name, peers, want)
		}
		return a
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add("a", 1)
	add("b", 2)
	add("c", 3)
	ssh, _ := proto.ParsePorts("tcp/22")
	must(s.Allow(Rule{"a", "b", ssh}))
	if a := check("c", "a", "b"); a.Restricted {
		t.Error("rules apply although restrictions are off")
	}

	must(s.Restrict(true))
	if a := check("a", "b"); !a.Restricted || len(a.Grants) != 0 {
		t.Errorf("a may be reached: %+v", a)
	}
	if a := check("b", "a"); len(a.Grants) != 1 || !slices.Equal(a.Grants[0].Ports, ssh) {
		t.Errorf("b: %+v", a)
	}
	check("c")
	if peers, _ := view("b", false); peers != nil {
		t.Errorf("an old client sees %v", peers)
	}
	if r, err := s.Peers(tokens["b"]); err != nil || len(r.Peers) != 0 {
		t.Errorf("an old client's status shows %v, %v", r.Peers, err)
	}

	must(s.Allow(Rule{Anyone, "c", nil}))
	if a := check("c", "a", "b"); len(a.Grants) != 2 {
		t.Errorf("c: %+v", a)
	}

	if err := s.Allow(Rule{"a", "nobody", nil}); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := s.Allow(Rule{"a", "a", nil}); err == nil {
		t.Error("a rule from a device to itself")
	}
	if err := s.Disallow(0, Rule{Anyone, "c", nil}); err == nil {
		t.Error("removed a rule that had moved")
	}
	must(s.Disallow(1, Rule{Anyone, "c", nil}))
	check("c")

	// A new device with the name of a removed one starts without access.
	must(s.Remove("a"))
	add("a", 4)
	check("a")
	if a := check("b"); len(a.Grants) != 0 {
		t.Errorf("rules survived: %+v", a)
	}
}
