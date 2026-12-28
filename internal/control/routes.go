package control

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/fujiezee/knotwire/internal/proto"
)

// Route is a network behind a device. It works when it is both offered and approved.
type Route struct {
	Device   string
	Network  netip.Prefix
	Offered  bool
	Approved bool
	// Limited says that only Users may use it.
	Limited  bool
	Users    []string
	Outdated bool // the device's client cannot enforce the limit, so the network stays closed
}

// routes are the networks that d may forward to.
func (d *Device) routes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range d.Approved {
		_, limited := d.Users[p.String()]
		if slices.Contains(d.Offers, p) && (!limited || d.RouteTools) {
			out = append(out, p)
		}
	}
	return out
}

// routesFor are the networks behind d that a device may use.
func (d *Device) routesFor(user string) []netip.Prefix {
	return slices.DeleteFunc(d.routes(), func(p netip.Prefix) bool {
		users, limited := d.Users[p.String()]
		return limited && !slices.Contains(users, user)
	})
}

// limits tells d which devices its limited networks are for.
func (st *state) limits(d *Device) (out []proto.RouteLimit) {
	for _, p := range d.routes() {
		users, limited := d.Users[p.String()]
		if !limited {
			continue
		}
		l := proto.RouteLimit{Network: p, From: []netip.Addr{}}
		for _, o := range st.Devices {
			if slices.Contains(users, o.Name) {
				l.From = append(l.From, o.Address)
			}
		}
		out = append(out, l)
	}
	return out
}

// SetRoute approves a network that a device offers, or withdraws the approval. If users are
// given, only they may use the network.
func (s *Store) SetRoute(device string, p netip.Prefix, approve bool, users ...string) error {
	return s.update(func(st *state) error {
		i := slices.IndexFunc(st.Devices, func(d Device) bool { return d.Name == device })
		if i < 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, device)
		}
		d := &st.Devices[i]
		at := slices.Index(d.Approved, p)
		if !approve {
			if at < 0 {
				return fmt.Errorf("%s is not approved for %s", p, device)
			}
			d.Approved = slices.Delete(d.Approved, at, at+1)
			delete(d.Users, p.String())
			return nil
		}
		if err := proto.ValidateRoute(p, st.Network); err != nil {
			return err
		}
		if !slices.Contains(d.Offers, p) {
			return fmt.Errorf("%s does not offer %s", device, p)
		}
		for _, o := range st.Devices {
			for _, q := range o.Approved {
				if q.Overlaps(p) && (o.Name != device || q != p) {
					return fmt.Errorf("%s overlaps with %s, approved for %s", p, q, o.Name)
				}
			}
		}
		for _, u := range users {
			if u == device {
				return fmt.Errorf("%s is on that network itself", u)
			}
			if !slices.ContainsFunc(st.Devices, func(d Device) bool { return d.Name == u }) {
				return fmt.Errorf("%w: %s", ErrNotFound, u)
			}
		}
		if at < 0 {
			d.Approved = append(d.Approved, p)
		}
		delete(d.Users, p.String())
		if len(users) > 0 {
			if d.Users == nil {
				d.Users = map[string][]string{}
			}
			d.Users[p.String()] = users
		}
		return nil
	})
}

func (d *Device) route(p netip.Prefix, offered, approved bool) Route {
	users, limited := d.Users[p.String()]
	return Route{d.Name, p, offered, approved, limited, users, limited && !d.RouteTools}
}

// Routes lists everything that is offered or approved.
func (s *Store) Routes() (out []Route, err error) {
	err = s.view(func(st *state) error {
		for _, d := range st.Devices {
			for _, p := range d.Offers {
				out = append(out, d.route(p, true, slices.Contains(d.Approved, p)))
			}
			for _, p := range d.Approved {
				if !slices.Contains(d.Offers, p) {
					out = append(out, d.route(p, false, true))
				}
			}
		}
		return nil
	})
	return out, err
}
