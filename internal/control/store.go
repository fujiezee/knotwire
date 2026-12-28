// Package control is the coordination server: it tracks devices, never private keys.
package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

var (
	ErrBadJoinKey = errors.New("join key is wrong, used or expired")
	ErrNotFound   = errors.New("device not found")
	ErrConflict   = errors.New("this device has already joined")
	ErrFull       = errors.New("no free addresses left in the network")
	errExists     = errors.New("a network already exists in this folder")
)

type joinKey struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

type Device struct {
	proto.Peer
	TokenHash string `json:"token_hash"`
	Filters   bool   `json:"filters"` // the client enforces access rules

	Offers   []netip.Prefix `json:"offers,omitempty"`
	Approved []netip.Prefix `json:"approved,omitempty"`
	// Users names the only devices that may use an approved network. A network without an
	// entry is open to all, one with an empty entry to none.
	Users      map[string][]string `json:"users,omitempty"`
	RouteTools bool                `json:"route_tools,omitempty"` // the client enforces Users

	Expires  time.Time `json:"expires,omitzero"`
	NoExpiry bool      `json:"no_expiry,omitempty"` // exempt from the policy
}

type state struct {
	Network  netip.Prefix `json:"network"`
	LastAddr netip.Addr   `json:"last_addr"`
	JoinKeys []joinKey    `json:"join_keys"`
	Devices  []Device     `json:"devices"`

	Restricted bool   `json:"restricted"`
	Rules      []Rule `json:"rules,omitempty"`
	Policy     Policy `json:"policy,omitzero"`
	Admin      string `json:"admin,omitempty"` // hash of the admin password

	Created   time.Time `json:"created,omitzero"`
	Limits    Limits    `json:"limits,omitzero"`
	Suspended bool      `json:"suspended,omitempty"`
}

// Store keeps the state in one file. Every operation locks and rereads it, so the admin
// commands can run while the server does. Secrets are stored only as hashes.
type Store struct {
	dir string
	now func() time.Time
}

// ValidateNetwork accepts private IPv4 ranges only, so a network can never capture
// internet traffic. Clients apply the same rule to what the server tells them.
func ValidateNetwork(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() || p.Bits() < 12 || p.Bits() > 29 {
		return fmt.Errorf("network %s must be a private IPv4 range between /12 and /29", p)
	}
	return nil
}

func Init(dir string, network netip.Prefix) (*Store, error) {
	return create(dir, network, func(*state) {})
}

func create(dir string, network netip.Prefix, prepare func(*state)) (*Store, error) {
	if err := ValidateNetwork(network); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := newStoreAt(dir)
	err := s.locked(func() error {
		if _, err := os.Stat(s.path()); err == nil {
			return errExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		st := &state{Network: network, LastAddr: network.Addr(), Policy: Policy{defaultLife, defaultIdle}}
		prepare(st)
		return s.save(st)
	})
	return s, err
}

func newStoreAt(dir string) *Store { return &Store{dir, time.Now} }

func Open(dir string) (*Store, error) {
	s := newStoreAt(dir)
	return s, s.view(func(*state) error { return nil })
}

func (s *Store) path() string { return filepath.Join(s.dir, "network.json") }

func (s *Store) locked(f func() error) error { return locked(filepath.Join(s.dir, "lock"), f) }

func locked(path string, f func() error) error {
	l, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close() // releases the lock
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return f()
}

func (s *Store) load() (*state, error) {
	b, err := os.ReadFile(s.path())
	if err != nil {
		return nil, err
	}
	st := new(state)
	return st, json.Unmarshal(b, st)
}

func (s *Store) save(st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(s.path(), b)
}

// WriteFile replaces a private file in one step, so a crash cannot leave half of it.
func WriteFile(path string, b []byte) error { return WriteFileAs(path, b, -1, -1) }

// WriteFileAs also gives the file to a user and group. It does so before the file gets its name,
// because whoever owns the folder could put another file there in between.
func WriteFileAs(path string, b []byte, uid, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if uid >= 0 {
		err = errors.Join(err, f.Chown(uid, gid))
	}
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *Store) view(f func(*state) error) error {
	return s.locked(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		return f(st)
	})
}

func (s *Store) update(f func(*state) error) error {
	return s.view(func(st *state) error {
		if err := f(st); err != nil {
			return err
		}
		return s.save(st)
	})
}

func hash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func sameHash(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// AddJoinKey creates a one-time secret that is valid until now+ttl.
func (s *Store) AddJoinKey(ttl time.Duration) (string, error) {
	if ttl <= 0 {
		return "", errors.New("the lifetime must be positive")
	}
	secret := proto.NewSecret()
	now := s.now()
	return secret, s.update(func(st *state) error {
		st.JoinKeys = slices.DeleteFunc(st.JoinKeys, func(k joinKey) bool { return !now.Before(k.Expires) })
		st.JoinKeys = append(st.JoinKeys, joinKey{hash(secret), now.Add(ttl)})
		return nil
	})
}

func (s *Store) Join(r proto.JoinRequest) (resp proto.JoinResponse, err error) {
	err = s.update(func(st *state) error {
		h, now := hash(r.Secret), s.now()
		i := slices.IndexFunc(st.JoinKeys, func(k joinKey) bool { return sameHash(k.Hash, h) && now.Before(k.Expires) })
		if i < 0 {
			return ErrBadJoinKey
		}
		if st.Suspended {
			return ErrSuspended
		}
		if slices.ContainsFunc(st.Devices, func(d Device) bool { return d.PublicKey == r.PublicKey }) {
			return ErrConflict
		}
		if st.Limits.Devices > 0 && len(st.Devices) >= st.Limits.Devices {
			return ErrDevices
		}
		addr, err := st.nextAddr()
		if err != nil {
			return err
		}
		st.JoinKeys = slices.Delete(st.JoinKeys, i, i+1)
		st.LastAddr = addr
		token := proto.NewSecret()
		st.Devices = append(st.Devices, Device{
			Peer:      proto.Peer{Name: st.uniqueName(r.Name), PublicKey: r.PublicKey, Address: addr, LastSeen: now},
			TokenHash: hash(token),
			Expires:   st.renewed(now),
		})
		resp = proto.JoinResponse{Token: token, Address: addr, Network: st.Network}
		return nil
	})
	return resp, err
}

// nextAddr continues after the last address given out, so a removed device's address is not
// handed to a new one until the range wraps around.
func (st *state) nextAddr() (netip.Addr, error) {
	used := map[netip.Addr]bool{st.Network.Addr(): true}
	for _, d := range st.Devices {
		used[d.Address] = true
	}
	a := st.LastAddr
	for range 1 << (32 - st.Network.Bits()) {
		a = a.Next()
		if !st.Network.Contains(a) {
			a = st.Network.Addr()
		}
		// Skip the broadcast address: the one whose successor leaves the range.
		if !used[a] && st.Network.Contains(a.Next()) {
			return a, nil
		}
	}
	return netip.Addr{}, ErrFull
}

func (st *state) uniqueName(name string) string {
	try := name
	for n := 2; slices.ContainsFunc(st.Devices, func(d Device) bool { return d.Name == try }); n++ {
		try = fmt.Sprintf("%s-%d", name, n)
	}
	return try
}

// Sync records where a device can be reached and returns what it may connect to.
func (s *Store) Sync(token string, r proto.SyncRequest) (proto.SyncResponse, error) {
	return s.sync(token, &r)
}

// Peers returns the same as Sync without recording anything.
func (s *Store) Peers(token string) (proto.SyncResponse, error) { return s.sync(token, nil) }

// device finds the device that owns token, unless the account is suspended.
func (st *state) device(token string) (*Device, error) {
	h := hash(token)
	i := slices.IndexFunc(st.Devices, func(d Device) bool { return sameHash(d.TokenHash, h) })
	if i < 0 {
		return nil, ErrNotFound
	}
	if st.Suspended {
		return nil, ErrSuspended
	}
	return &st.Devices[i], nil
}

func (s *Store) sync(token string, r *proto.SyncRequest) (resp proto.SyncResponse, err error) {
	err = s.view(func(st *state) error {
		d, err := st.device(token)
		if err != nil {
			return err
		}
		now := s.now()
		// Before recording the visit, so an idle device cannot renew itself.
		if st.expired(d, now) {
			return ErrExpired
		}
		stale := now.Sub(d.LastSeen) > time.Minute
		if r != nil && (stale || d.Filters != r.Filters || d.RouteTools != r.RouteTools || !slices.Equal(d.Offers, r.Offers) || !slices.Equal(d.Endpoints, r.Endpoints)) {
			d.Endpoints, d.Filters, d.Offers, d.LastSeen = r.Endpoints, r.Filters, r.Offers, now
			d.RouteTools = r.RouteTools
			if err := s.save(st); err != nil {
				return err
			}
		}
		resp.Access, resp.Routes, resp.Limits = st.access(d), d.routes(), st.limits(d)
		if !d.NoExpiry {
			resp.Expires = d.Expires
		}
		resp.Peers = make([]proto.Peer, 0, len(st.Devices)-1)
		if st.Restricted && !d.Filters {
			return nil // it would accept everything, so it gets no peers
		}
		for _, o := range st.Devices {
			if o.Name != d.Name && !st.expired(&o, now) && st.connected(d, &o) {
				p := o.Peer
				p.Routes = o.routesFor(d.Name)
				resp.Peers = append(resp.Peers, p)
			}
		}
		return nil
	})
	return resp, err
}

// Authenticate returns the public key of the device that owns token.
func (s *Store) Authenticate(token string) (publicKey string, err error) {
	err = s.view(func(st *state) error {
		d, err := st.device(token)
		if err != nil {
			return err
		}
		if st.expired(d, s.now()) {
			return ErrExpired
		}
		publicKey = d.PublicKey
		return nil
	})
	return publicKey, err
}

func (s *Store) Remove(name string) error {
	return s.update(func(st *state) error {
		n := len(st.Devices)
		st.Devices = slices.DeleteFunc(st.Devices, func(d Device) bool { return d.Name == name })
		if len(st.Devices) == n {
			return ErrNotFound
		}
		// A new device could take the same name, and must not inherit the rules.
		st.Rules = slices.DeleteFunc(st.Rules, func(r Rule) bool { return r.From == name || r.To == name })
		for _, d := range st.Devices {
			for p, users := range d.Users {
				d.Users[p] = slices.DeleteFunc(users, func(u string) bool { return u == name })
			}
		}
		return nil
	})
}
