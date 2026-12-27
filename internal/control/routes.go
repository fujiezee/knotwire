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
}

// routes are the networks that d may forward to.
func (d *Device) routes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range d.Approved {
		if slices.Contains(d.Offers, p) {
			out = append(out, p)
		}
	}
	return out
}

// SetRoute approves a network that a device offers, or withdraws the approval.
func (s *Store) SetRoute(device string, p netip.Prefix, approve bool) error {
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
		if at < 0 {
			d.Approved = append(d.Approved, p)
		}
		return nil
	})
}

// Routes lists everything that is offered or approved.
func (s *Store) Routes() (out []Route, err error) {
	err = s.view(func(st *state) error {
		for _, d := range st.Devices {
			for _, p := range d.Offers {
				out = append(out, Route{d.Name, p, true, slices.Contains(d.Approved, p)})
			}
			for _, p := range d.Approved {
				if !slices.Contains(d.Offers, p) {
					out = append(out, Route{d.Name, p, false, true})
				}
			}
		}
		return nil
	})
	return out, err
}
