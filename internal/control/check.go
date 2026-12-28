package control

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

const (
	onlineFor = 2 * time.Minute // LastSeen is updated about once a minute
	probeWait = 15 * time.Second
	// maxWaiting limits the checks that wait for gateways.
	maxWaiting = 64
)

// checked is the outcome of the conditions that the server knows.
type checked struct {
	steps   []proto.CheckStep
	ok      bool
	gateway *Device // set if the target is behind a device
	network netip.Prefix
}

func (c *checked) add(name string, ok bool, format string, args ...any) bool {
	c.steps = append(c.steps, proto.CheckStep{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
	c.ok = ok
	return ok
}

// check goes through the conditions for a TCP connection. With full, it explains networks that
// from may not use. Otherwise it does not even say that they exist.
func (st *state) check(from *Device, to netip.AddrPort, now time.Time, full bool) (c checked) {
	if st.expired(from, now) {
		c.add("access", false, "the access of %s has expired; renew it with: knotwire-server renew %s", from.Name, from.Name)
		return c
	}
	if st.Restricted && !from.Filters {
		c.add("access", false, "the client on %s is too old for access rules; update it", from.Name)
		return c
	}
	var target *Device
	if st.Network.Contains(to.Addr()) {
		i := slices.IndexFunc(st.Devices, func(d Device) bool { return d.Address == to.Addr() })
		if i < 0 || !full && !st.connected(from, &st.Devices[i]) {
			c.add("device", false, "no device that %s may reach has the address %s", from.Name, to.Addr())
			return c
		}
		target = &st.Devices[i]
		if !c.add("device", target.Name != from.Name, "%s is %s", to.Addr(), target.Name) {
			return c
		}
	} else {
		var problem string
		target, c.network, problem = st.gateway(from, to.Addr())
		if problem != "" {
			if !full {
				problem = fmt.Sprintf("no network with this address is open to %s; the owner can see why with: knotwire-server check %s %s", from.Name, from.Name, to)
			}
			c.add("network", false, "%s", problem)
			return c
		}
		c.gateway = target
		c.add("network", true, "%s is behind %s and open to %s", c.network, target.Name, from.Name)
	}

	switch {
	case !st.Restricted:
		c.add("access rules", true, "no restrictions")
	case st.permits(from, target, to, c.gateway != nil):
		c.add("access rules", true, "a rule allows tcp/%d", to.Port())
	default:
		c.add("access rules", false, "no rule lets %s open tcp/%d there", from.Name, to.Port())
		return c
	}

	if st.expired(target, now) {
		c.add(target.Name, false, "its access has expired; renew it with: knotwire-server renew %s", target.Name)
	} else if ago := now.Sub(target.LastSeen); ago > onlineFor {
		c.add(target.Name, false, "offline since %s", target.LastSeen.Local().Format(time.DateTime))
	} else {
		c.add(target.Name, true, "online")
	}
	return c
}

// gateway finds the device to reach a through. If there is none, problem says what is missing.
func (st *state) gateway(from *Device, a netip.Addr) (gw *Device, network netip.Prefix, problem string) {
	contains := func(p netip.Prefix) bool { return p.Contains(a) }
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.Name == from.Name {
			continue
		}
		if p := d.routesFor(from.Name); slices.ContainsFunc(p, contains) {
			return d, p[slices.IndexFunc(p, contains)], ""
		}
		for _, p := range d.Approved {
			if !contains(p) {
				continue
			}
			users, limited := d.Users[p.String()]
			switch {
			case !slices.Contains(d.Offers, p):
				problem = fmt.Sprintf("%s is approved, but %s does not offer it any more", p, d.Name)
			case limited && !d.RouteTools:
				problem = fmt.Sprintf("the client on %s is too old to open %s to chosen devices only; update it", d.Name, p)
			case limited && !slices.Contains(users, from.Name):
				problem = fmt.Sprintf("%s is open to %s, but not to %s", p, orNobody(users), from.Name)
			}
		}
		for _, p := range d.Offers {
			if contains(p) && !slices.Contains(d.Approved, p) && problem == "" {
				problem = fmt.Sprintf("%s offers %s, but it is not approved; use: knotwire-server approve %s %s", d.Name, p, d.Name, p)
			}
		}
	}
	if problem == "" {
		problem = fmt.Sprintf("no other device offers a network with the address %s", a)
	}
	return nil, netip.Prefix{}, problem
}

func orNobody(names []string) string {
	if len(names) == 0 {
		return "no device"
	}
	return strings.Join(names, ", ")
}

// permits looks for a rule that lets from open to, which belongs to target or is behind it.
func (st *state) permits(from, target *Device, to netip.AddrPort, behind bool) bool {
	return slices.ContainsFunc(st.Rules, func(r Rule) bool {
		if behind {
			if !slices.ContainsFunc(r.networks(from.Name, target), func(p netip.Prefix) bool { return p.Contains(to.Addr()) }) {
				return false
			}
		} else if !r.covers(from.Name, target.Name) {
			return false
		}
		return len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(p proto.Ports) bool {
			return p.Protocol == "tcp" && p.First <= to.Port() && to.Port() <= p.Last
		})
	})
}

// Check explains to the owner whether a device can open a TCP connection.
func (s *Store) Check(device string, to netip.AddrPort) (steps []proto.CheckStep, err error) {
	err = s.view(func(st *state) error {
		i := slices.IndexFunc(st.Devices, func(d Device) bool { return d.Name == device })
		if i < 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, device)
		}
		steps = st.check(&st.Devices[i], to, s.now(), true).steps
		return nil
	})
	return steps, err
}

// probes holds the checks that wait for a gateway. Gateways are known by their token's hash.
type probes struct {
	mu      sync.Mutex
	waiting map[string]*waiting
}

type waiting struct {
	gateway string
	probe   proto.Probe
	result  chan proto.ProbeResult
}

func (p *probes) start(gateway string, to netip.AddrPort) *waiting {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, w := range p.waiting {
		if w.gateway == gateway {
			n++
		}
	}
	if n >= proto.MaxProbes || len(p.waiting) >= maxWaiting {
		return nil
	}
	w := &waiting{gateway, proto.Probe{ID: proto.NewSecret(), To: to}, make(chan proto.ProbeResult, 1)}
	p.waiting[w.probe.ID] = w
	return w
}

func (p *probes) stop(w *waiting) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.waiting, w.probe.ID)
}

// exchange takes a gateway's results and returns what it should try. A probe is repeated until
// its result arrives, so the gateway has to ignore those it already knows.
func (p *probes) exchange(gateway string, results []proto.ProbeResult) (out []proto.Probe) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range results {
		if w := p.waiting[r.ID]; w != nil && w.gateway == gateway {
			w.result <- r
			delete(p.waiting, r.ID)
		}
	}
	for _, w := range p.waiting {
		if w.gateway == gateway {
			out = append(out, w.probe)
		}
	}
	return out
}

// check answers a device, and lets the gateway try the target if there is one.
func (p *probes) check(s *Store, w http.ResponseWriter, r *http.Request) {
	var req proto.CheckRequest
	if !read(w, r, &req) {
		return
	}
	if !req.To.Addr().Is4() || req.To.Port() == 0 {
		http.Error(w, "invalid address or port", http.StatusBadRequest)
		return
	}
	var resp proto.CheckResponse
	var gateway string
	err := s.view(func(st *state) error {
		d, err := st.device(bearer(r))
		if err != nil {
			return err
		}
		if st.expired(d, s.now()) {
			return ErrExpired
		}
		c := st.check(d, req.To, s.now(), false)
		resp.Steps = c.steps
		if c.gateway != nil {
			resp.Gateway, resp.Network = c.gateway.Name, c.network
			if c.ok && c.gateway.RouteTools {
				gateway = c.gateway.TokenHash
			}
		}
		return nil
	})
	if err == nil && gateway != "" {
		if wait := p.start(gateway, req.To); wait != nil {
			defer p.stop(wait)
			c := http.NewResponseController(w)
			end := time.Now().Add(probeWait + 5*time.Second)
			c.SetReadDeadline(end)
			c.SetWriteDeadline(end)
			select {
			case result := <-wait.result:
				resp.Probe = &result
			case <-r.Context().Done():
				return
			case <-time.After(probeWait):
			}
		}
	}
	reply(w, resp, err)
}
