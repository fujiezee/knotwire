package control

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/fujiezee/knotwire/internal/proto"
)

// Anyone stands for every device in a rule. It is not a valid device name.
const Anyone = "*"

// Rule lets one device open connections to another, or to a network behind one. In that case
// To holds the network, such as 192.168.5.0/24. No ports means all traffic.
type Rule struct {
	From  string        `json:"from"`
	To    string        `json:"to"`
	Ports []proto.Ports `json:"ports,omitempty"`
}

func (r Rule) covers(from, to string) bool {
	return from != to && (r.From == Anyone || r.From == from) && (r.To == Anyone || r.To == to)
}

// networks returns the parts of d's networks that r lets from reach.
func (r Rule) networks(from string, d *Device) (out []netip.Prefix) {
	to, err := netip.ParsePrefix(r.To)
	if err != nil || from == d.Name || r.From != Anyone && r.From != from {
		return nil
	}
	for _, p := range d.routesFor(from) {
		if p.Overlaps(to) {
			if to.Bits() > p.Bits() {
				p = to
			}
			out = append(out, p)
		}
	}
	return out
}

func (st *state) connected(a, b *Device) bool {
	return !st.Restricted || slices.ContainsFunc(st.Rules, func(r Rule) bool {
		return r.covers(a.Name, b.Name) || r.covers(b.Name, a.Name) || r.networks(a.Name, b) != nil || r.networks(b.Name, a) != nil
	})
}

// access lists what may reach d.
func (st *state) access(d *Device) proto.Access {
	out := proto.Access{Restricted: st.Restricted}
	if !st.Restricted {
		return out
	}
	for _, r := range st.Rules {
		for _, o := range st.Devices {
			if r.covers(o.Name, d.Name) {
				out.Grants = append(out.Grants, proto.Grant{From: o.Address, Ports: r.Ports})
			}
			for _, p := range r.networks(o.Name, d) {
				out.Grants = append(out.Grants, proto.Grant{From: o.Address, To: p, Ports: r.Ports})
			}
		}
	}
	return out
}

// Allow adds a rule. Rules have no effect until restrictions are on.
func (s *Store) Allow(r Rule) error {
	return s.update(func(st *state) error {
		names := []string{r.From, r.To}
		if p, err := netip.ParsePrefix(r.To); err == nil {
			if err := proto.ValidateRoute(p, st.Network); err != nil {
				return err
			}
			names = names[:1]
		}
		for _, name := range names {
			if name != Anyone && !slices.ContainsFunc(st.Devices, func(d Device) bool { return d.Name == name }) {
				return fmt.Errorf("%w: %s", ErrNotFound, name)
			}
		}
		if r.From == r.To && r.From != Anyone {
			return errors.New("a rule needs two different devices")
		}
		st.Rules = append(st.Rules, r)
		return nil
	})
}

// Disallow removes the rule at a position in the list from Rules, if it is still r.
func (s *Store) Disallow(i int, r Rule) error {
	return s.update(func(st *state) error {
		if i < 0 || i >= len(st.Rules) || !same(st.Rules[i], r) {
			return errors.New("the rules have changed; list them again")
		}
		st.Rules = slices.Delete(st.Rules, i, i+1)
		return nil
	})
}

func same(a, b Rule) bool {
	return a.From == b.From && a.To == b.To && slices.Equal(a.Ports, b.Ports)
}

func (s *Store) Restrict(on bool) error {
	return s.update(func(st *state) error { st.Restricted = on; return nil })
}

// Rules also returns the devices whose client is too old to enforce rules.
func (s *Store) Rules() (restricted bool, rules []Rule, outdated []string, err error) {
	err = s.view(func(st *state) error {
		restricted, rules = st.Restricted, st.Rules
		for _, d := range st.Devices {
			if !d.Filters {
				outdated = append(outdated, d.Name)
			}
		}
		return nil
	})
	return restricted, rules, outdated, err
}
