package control

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fujiezee/knotwire/internal/limit"
	"github.com/fujiezee/knotwire/internal/proto"
)

const (
	sessionLife = 12 * time.Hour
	maxSessions = 100
	joinKeyLife = time.Hour
	maxRenewal  = 3650
)

// NewAdminPassword replaces the account's admin password. It is random, so a plain hash is
// enough to store. Passwords that people choose go through slowHash. Existing sessions end.
func (s *Store) NewAdminPassword() (string, error) {
	password := proto.NewSecret()
	return password, s.update(func(st *state) error { st.Admin = hash(password); return nil })
}

type session struct {
	device   string // hash of the device's token
	password string // hash of the password it was opened with
	ends     time.Time
}

// admin serves the admin page's requests for one account.
type admin struct {
	store   *Store
	account string
	meter   *meter
	probes  *probes
	router  *router // only for the account that manages the others

	mu       sync.Mutex
	sessions map[string]session // by hash

	// attempts counts wrong passwords by device, and by session for changes of the password. The
	// public page counts sign-ins by address itself.
	attempts *limit.Limiter[string]
}

const tooMany = "too many attempts"

func (a *admin) signIn(device, password string) (string, error) {
	var current string
	var suspended bool
	if err := a.store.view(func(st *state) error { current, suspended = st.Admin, st.Suspended; return nil }); err != nil {
		return "", err
	}
	if ok, err := checkPassword(current, password); err != nil {
		return "", err
	} else if !ok {
		return "", errPassword
	}
	if suspended {
		return "", ErrSuspended
	}
	id, now := proto.NewSecret(), a.store.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if now.After(s.ends) || len(a.sessions) >= maxSessions {
			delete(a.sessions, k)
		}
	}
	a.sessions[hash(id)] = session{device, current, now.Add(sessionLife)}
	return id, nil
}

var (
	errPassword = errors.New("wrong password")
	errSignIn   = errors.New("sign in first")
)

// allowed checks the device and, unless it is signing in, its session.
func (a *admin) allowed(r *http.Request, signingIn bool) (device string, err error) {
	if r.Context().Value(fromWeb{}) != nil {
		return "", a.store.view(func(st *state) error {
			if signingIn || a.open(st, r, webDevice) {
				return nil
			}
			return errSignIn
		})
	}
	token := bearer(r)
	return device, a.store.view(func(st *state) error {
		d, err := st.device(token)
		if err != nil {
			return err
		}
		now := a.store.now()
		if st.expired(d, now) {
			return ErrExpired
		}
		device = d.Name
		if signingIn {
			return nil
		}
		if !a.open(st, r, d.TokenHash) {
			return errSignIn
		}
		return nil
	})
}

// open reports whether the request has a session that belongs to device.
func (a *admin) open(st *state, r *http.Request, device string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[hash(r.Header.Get(proto.HeaderSession))]
	return ok && !st.Suspended && !a.store.now().After(s.ends) && s.device == device && st.Admin != "" && s.password == st.Admin
}

func (a *admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(r.URL.Path, proto.PathAdmin)
	device, err := a.allowed(r, action == "sign-in")
	if err != nil {
		if errors.Is(err, errSignIn) {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		reply(w, nil, err)
		return
	}
	if a.owner(w, r, action) {
		return
	}
	if r.Method == http.MethodGet && action == "state" {
		v, err := a.stateFor(r, device)
		reply(w, v, err)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "unknown action", http.StatusNotFound)
		return
	}
	switch action {
	case "sign-in":
		var req proto.AdminSignIn
		if !read(w, r, &req) {
			return
		}
		owner := hash(bearer(r))
		if r.Context().Value(fromWeb{}) != nil {
			owner = webDevice
		} else if !a.attempts.Begin(owner) {
			http.Error(w, tooMany, http.StatusTooManyRequests)
			return
		}
		id, err := a.signIn(owner, req.Password)
		if !errors.Is(err, errPassword) {
			a.attempts.Passed(owner)
		}
		if errors.Is(err, errPassword) {
			log.Printf("account %s: wrong admin password%s", a.account, by(device))
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if errors.Is(err, ErrSuspended) {
			http.Error(w, err.Error(), http.StatusLocked) // forbidden would mean a wrong web key
			return
		}
		reply(w, proto.AdminSession{Session: id}, err)
		return
	case "sign-out":
		a.mu.Lock()
		delete(a.sessions, hash(r.Header.Get(proto.HeaderSession)))
		a.mu.Unlock()
		reply(w, struct{}{}, nil)
		return
	case "password":
		var req proto.AdminPassword
		if !read(w, r, &req) {
			return
		}
		session := hash(r.Header.Get(proto.HeaderSession))
		if !a.attempts.Begin(session) {
			http.Error(w, tooMany, http.StatusTooManyRequests)
			return
		}
		err := a.store.changePassword(req.Current, req.Password)
		if !errors.Is(err, errPassword) {
			a.attempts.Passed(session)
		}
		if errors.Is(err, errPassword) || errors.Is(err, errPasswordLength) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, struct{}{}, err)
		return
	case "key":
		secret, err := a.store.AddJoinKey(joinKeyLife)
		reply(w, proto.AdminKey{Secret: secret, Minutes: int(joinKeyLife / time.Minute)}, err)
		return
	}

	var c proto.AdminChange
	if !read(w, r, &c) {
		return
	}
	if action == "check" {
		a.check(w, r, c)
		return
	}
	if err := a.change(action, c); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf("account %s: admin page%s: %s", a.account, by(device), action)
	v, err := a.stateFor(r, device)
	reply(w, v, err)
}

func (a *admin) stateFor(r *http.Request, device string) (proto.AdminState, error) {
	v, err := a.state(device)
	v.Owner = a.router != nil && r.Context().Value(fromWeb{}) != nil
	return v, err
}

func by(device string) string {
	if device == "" {
		return ""
	}
	return " on " + device
}

func (a *admin) change(action string, c proto.AdminChange) error {
	switch action {
	case "renew":
		if c.Days < 0 || c.Days > maxRenewal {
			return fmt.Errorf("give a number of days up to %d", maxRenewal)
		}
		return a.store.Renew(c.Device, time.Duration(c.Days)*day, c.Never)
	case "remove":
		return a.store.Remove(c.Device)
	case "route":
		if !c.Limited {
			return a.store.SetRoute(c.Device, c.Network, c.Approve)
		}
		if len(c.Users) == 0 {
			// Without names, SetRoute would open the network to everyone.
			return errors.New("choose at least one device")
		}
		return a.store.SetRoute(c.Device, c.Network, c.Approve, c.Users...)
	case "allow":
		ports, err := proto.ParsePorts(c.Rule.Ports)
		if err != nil {
			return err
		}
		return a.store.Allow(Rule{From: c.Rule.From, To: c.Rule.To, Ports: ports})
	case "disallow":
		ports, err := proto.ParsePorts(c.Rule.Ports)
		if err != nil {
			return err
		}
		return a.store.Disallow(c.Index, Rule{From: c.Rule.From, To: c.Rule.To, Ports: ports})
	case "restrict":
		return a.store.Restrict(c.On)
	}
	return errors.New("unknown action")
}

// check is like the owner's command, but also lets the gateway try the target.
func (a *admin) check(w http.ResponseWriter, r *http.Request, c proto.AdminChange) {
	if !c.To.Addr().Is4() || c.To.Port() == 0 {
		http.Error(w, "give an IPv4 address with a port, such as 192.168.5.10:22", http.StatusBadRequest)
		return
	}
	var resp proto.CheckResponse
	var gateway string
	err := a.store.view(func(st *state) error {
		i := slices.IndexFunc(st.Devices, func(d Device) bool { return d.Name == c.Device })
		if i < 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, c.Device)
		}
		resp, gateway = st.check(&st.Devices[i], c.To, a.store.now(), true).response()
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err == nil && gateway != "" {
		resp.Probe = a.probes.ask(w, r, gateway, c.To)
	}
	reply(w, resp, err)
}

func (a *admin) state(self string) (out proto.AdminState, err error) {
	out = proto.AdminState{Account: a.account, Self: self, Devices: []proto.AdminDevice{}, Routes: []proto.AdminRoute{}, Rules: []proto.AdminRule{}}
	devices, err := a.store.Status()
	if err != nil {
		return out, err
	}
	routes, err := a.store.Routes()
	if err != nil {
		return out, err
	}
	restricted, rules, _, err := a.store.Rules()
	if err != nil {
		return out, err
	}
	limits, _, err := a.store.Limits()
	if err != nil {
		return out, err
	}
	out.MaxDevices, out.RelayGB, out.Relayed = limits.Devices, limits.RelayGB, a.meter.bytes()
	out.Restricted = restricted
	now := a.store.now()
	for _, d := range devices {
		v := proto.AdminDevice{
			Name: d.Name, Address: d.Address, LastSeen: d.LastSeen, Expired: d.Expired,
			Online: !d.Expired && now.Sub(d.LastSeen) <= onlineFor, Outdated: !d.Filters,
		}
		if !d.Ends.IsZero() {
			v.Ends = &d.Ends
		}
		out.Devices = append(out.Devices, v)
	}
	for _, r := range routes {
		out.Routes = append(out.Routes, proto.AdminRoute{
			Device: r.Device, Network: r.Network, Offered: r.Offered, Approved: r.Approved,
			Limited: r.Limited, Users: append([]string{}, r.Users...), Outdated: r.Outdated,
		})
	}
	for _, r := range rules {
		out.Rules = append(out.Rules, proto.AdminRule{From: r.From, To: r.To, Ports: proto.FormatPorts(r.Ports)})
	}
	return out, nil
}

// response also returns the gateway to ask, if the server's part of the check went well.
func (c checked) response() (r proto.CheckResponse, gateway string) {
	r.Steps = c.steps
	if c.gateway != nil {
		r.Gateway, r.Network = c.gateway.Name, c.network
		if c.ok && c.gateway.RouteTools {
			gateway = c.gateway.TokenHash
		}
	}
	return r, gateway
}

// ask lets a gateway try a target. It returns nil if the gateway does not report in time.
func (p *probes) ask(w http.ResponseWriter, r *http.Request, gateway string, to netip.AddrPort) *proto.ProbeResult {
	wait := p.start(gateway, to)
	if wait == nil {
		return nil
	}
	defer p.stop(wait)
	c := http.NewResponseController(w)
	end := time.Now().Add(probeWait + 5*time.Second)
	c.SetReadDeadline(end)
	c.SetWriteDeadline(end)
	select {
	case result := <-wait.result:
		return &result
	case <-r.Context().Done():
	case <-time.After(probeWait):
	}
	return nil
}
