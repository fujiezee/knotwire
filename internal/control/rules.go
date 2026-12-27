package control

import (
	"errors"
	"fmt"
	"slices"

	"github.com/fujiezee/knotwire/internal/proto"
)

// Anyone stands for every device in a rule. It is not a valid device name.
const Anyone = "*"

// Rule lets one device open connections to another. No ports means all traffic.
type Rule struct {
	From  string        `json:"from"`
	To    string        `json:"to"`
	Ports []proto.Ports `json:"ports,omitempty"`
}

func (r Rule) covers(from, to string) bool {
	return from != to && (r.From == Anyone || r.From == from) && (r.To == Anyone || r.To == to)
}

func (st *state) connected(a, b string) bool {
	return !st.Restricted || slices.ContainsFunc(st.Rules, func(r Rule) bool { return r.covers(a, b) || r.covers(b, a) })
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
		}
	}
	return out
}

// Allow adds a rule. Rules have no effect until restrictions are on.
func (s *Store) Allow(r Rule) error {
	return s.update(func(st *state) error {
		for _, name := range []string{r.From, r.To} {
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
