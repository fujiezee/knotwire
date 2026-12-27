package control

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrExpired means the device is still a member, but needs to be renewed by the owner.
var ErrExpired = errors.New("access has expired")

const (
	day = 24 * time.Hour
	// Defaults for new networks.
	defaultLife = 180 * day
	defaultIdle = 90 * day
)

// Policy says when devices lose access. Zero means never.
type Policy struct {
	Life time.Duration `json:"life"` // after joining or renewal
	Idle time.Duration `json:"idle"` // after the last connection
}

// DeviceStatus is a device with the state of its access.
type DeviceStatus struct {
	Device
	Expired bool
	// Ends is when access ends if the device stays connected. Zero means never.
	Ends time.Time
}

func (st *state) expired(d *Device, now time.Time) bool {
	if d.NoExpiry {
		return false
	}
	return !d.Expires.IsZero() && !now.Before(d.Expires) ||
		st.Policy.Idle > 0 && now.Sub(d.LastSeen) >= st.Policy.Idle
}

func (st *state) renewed(now time.Time) time.Time {
	if st.Policy.Life == 0 {
		return time.Time{}
	}
	return now.Add(st.Policy.Life)
}

// Renew restores or extends a device's access: for life, or as the policy says if life is 0.
// never exempts the device from the policy.
func (s *Store) Renew(name string, life time.Duration, never bool) error {
	return s.update(func(st *state) error {
		i := slices.IndexFunc(st.Devices, func(d Device) bool { return d.Name == name })
		if i < 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		d, now := &st.Devices[i], s.now()
		d.NoExpiry, d.Expires = never, time.Time{}
		if !never {
			d.Expires = st.renewed(now)
			if life != 0 {
				d.Expires = now.Add(life)
			}
		}
		// Otherwise a device that was idle too long would still be expired.
		d.LastSeen = now
		return nil
	})
}

// SetPolicy changes the policy. A new life applies to devices that join or are renewed later.
func (s *Store) SetPolicy(change func(*Policy)) error {
	return s.update(func(st *state) error { change(&st.Policy); return nil })
}

func (s *Store) Policy() (p Policy, err error) {
	err = s.view(func(st *state) error { p = st.Policy; return nil })
	return p, err
}

func (s *Store) Status() (out []DeviceStatus, err error) {
	err = s.view(func(st *state) error {
		now := s.now()
		for _, d := range st.Devices {
			e := DeviceStatus{Device: d, Expired: st.expired(&d, now)}
			if !d.NoExpiry {
				e.Ends = d.Expires
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}
