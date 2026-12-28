package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/names"
	"github.com/fujiezee/knotwire/internal/proto"
)

const checkTimeout = 10 * time.Second

// Around is what a check needs from the device it runs on.
type Around struct {
	Dial  func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	Local func() []netip.Prefix
	// Source is the address this device would use to reach another one.
	Source func(to netip.Addr) (netip.Addr, error)
}

// System is the device as programs on it see it.
var System = Around{
	Dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", to.String())
	},
	Local: engine.LocalPrefixes,
	Source: func(to netip.Addr) (netip.Addr, error) {
		c, err := net.Dial("udp", netip.AddrPortFrom(to, 9).String()) // sends nothing
		if err != nil {
			return netip.Addr{}, err
		}
		defer c.Close()
		a, err := netip.ParseAddrPort(c.LocalAddr().String())
		return a.Addr().Unmap(), err
	},
}

// ErrCheck means that a step failed. The step says why.
var ErrCheck = errors.New("the connection does not work")

// Check goes through the conditions for a TCP connection to target, such as nas:22 or
// 192.168.5.10:22, and passes each to report. It stops at the first that fails.
func Check(ctx context.Context, api *API, s *State, target string, around Around, report func(proto.CheckStep)) error {
	step := func(ok bool, name, format string, args ...any) bool {
		report(proto.CheckStep{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
		return ok
	}
	to, err := resolve(ctx, api, s, target)
	if err != nil {
		return err
	}
	r, err := api.Check(ctx, to)
	if err != nil {
		return err
	}
	for _, c := range r.Steps {
		if report(c); !c.OK {
			return ErrCheck
		}
	}

	if r.Gateway != "" {
		if !s.AcceptRoutes {
			step(false, "this device", "does not use networks behind other devices; turn it on with: knotwire accept-routes on")
			return ErrCheck
		}
		if slices.ContainsFunc(append(around.Local(), s.Offers...), r.Network.Overlaps) {
			step(false, "this device", "is on %s itself, or on a network that overlaps it, so it does not use %s", r.Network, r.Gateway)
			return ErrCheck
		}
	}
	if from, err := around.Source(to.Addr()); err != nil {
		step(false, "this device", "has no route to %s: %v", to.Addr(), err)
		return ErrCheck
	} else if !step(from == s.Address, "this device", "%s", tunnelText(from, s.Address)) {
		return ErrCheck
	}

	if r.Gateway != "" {
		switch p := r.Probe; {
		case p == nil:
			step(true, r.Gateway, "did not report whether it reaches %s; its client may be too old", to)
		case p.Error != "":
			step(false, r.Gateway, "cannot connect to %s: %s", to, p.Error)
			return ErrCheck
		default:
			step(true, r.Gateway, "connected to %s in %d ms%s", to, p.Millis, through(p))
		}
	}

	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	start := time.Now()
	c, err := around.Dial(ctx, to)
	if err != nil {
		step(false, "connection", "%s", engine.Explain(err))
		return ErrCheck
	}
	c.Close()
	step(true, "connection", "opened in %d ms", time.Since(start).Milliseconds())
	return nil
}

func tunnelText(from, self netip.Addr) string {
	if from == self {
		return "sends this traffic into the tunnel"
	}
	return fmt.Sprintf("sends this traffic out from %s, not into the tunnel; check that knotwire is running here", from)
}

// proxies is a range for tests that proxy programs use for their own interface.
var proxies = netip.MustParsePrefix("198.18.0.0/15")

func through(p *proto.ProbeResult) string {
	if !p.Source.IsValid() {
		return ""
	}
	text := fmt.Sprintf(" from %s", p.Source)
	if p.Interface != "" {
		text = fmt.Sprintf(" through %s (%s)", p.Interface, p.Source)
	}
	if proxies.Contains(p.Source) {
		text += "; this looks like a proxy, which can accept connections to machines that do not exist"
	}
	return text
}

func resolve(ctx context.Context, api *API, s *State, target string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(target)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 {
		return netip.AddrPort{}, errors.New("give an address or device with a port, such as 192.168.5.10:22")
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		r, err := api.Peers(ctx)
		if err != nil {
			return netip.AddrPort{}, err
		}
		name := strings.TrimSuffix(host, "."+names.Domain)
		i := slices.IndexFunc(r.Peers, func(p proto.Peer) bool { return p.Name == name })
		if i < 0 {
			return netip.AddrPort{}, fmt.Errorf("there is no device named %s that this one may reach", host)
		}
		a = r.Peers[i].Address
	}
	if !a.Is4() {
		return netip.AddrPort{}, errors.New("only IPv4 addresses can be checked")
	}
	return netip.AddrPortFrom(a, uint16(n)), nil
}
