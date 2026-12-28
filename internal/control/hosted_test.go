package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

const password = "a long password"

type hosted struct {
	t   *testing.T
	dir string
	web *Web
}

func newHosted(t *testing.T) *hosted {
	dir := t.TempDir()
	if _, err := Init(dir, netip.MustParsePrefix("10.77.0.0/16")); err != nil {
		t.Fatal(err)
	}
	return &hosted{t, dir, NewWeb(Handler(dir), [32]byte{}, "example.com:8440")}
}

func (h *hosted) call(action, session string, in, out any) int {
	h.t.Helper()
	method, body := "GET", []byte(nil)
	if in != nil {
		method = "POST"
		body, _ = json.Marshal(in)
	}
	status, answer, err := h.web.Admin(h.t.Context(), method, action, session, body)
	if err != nil {
		h.t.Fatal(err)
	}
	if status == http.StatusOK && out != nil {
		if err := json.Unmarshal(answer, out); err != nil {
			h.t.Fatal(err)
		}
	}
	return status
}

func (h *hosted) signIn(account, password string) (string, int) {
	h.t.Helper()
	var s proto.AdminSession
	code := h.call("sign-in", "", proto.AdminSignIn{Account: account, Password: password}, &s)
	return s.Session, code
}

func (h *hosted) owner() string {
	h.t.Helper()
	s, _ := Open(h.dir)
	p, err := s.NewAdminPassword()
	if err != nil {
		h.t.Fatal(err)
	}
	id, code := h.signIn(DefaultAccount, p)
	if code != 200 {
		h.t.Fatalf("owner: %d", code)
	}
	return id
}

func TestInvitation(t *testing.T) {
	h := newHosted(t)
	owner := h.owner()
	invite := func() string {
		var i proto.OwnerInvited
		if code := h.call("invite", owner, proto.OwnerChange{Note: "a friend", Devices: 2, RelayGB: 5}, &i); code != 200 {
			t.Fatalf("invite: %d", code)
		}
		return i.Secret
	}
	register := func(invite, name, password string) (string, int) {
		var s proto.AdminSession
		code := h.call("register", "", proto.AdminRegister{Invite: invite, Account: name, Password: password}, &s)
		return s.Session, code
	}
	code := invite()
	for _, c := range []struct {
		invite, name, password string
		want                   int
	}{
		{"wrong", "alice", password, 401}, {"", "alice", password, 401},
		{code, "alice", "short", 400}, {code, "alice", strings.Repeat("x", 73), 400},
		{code, "../x", password, 400}, {code, "al", password, 400}, {code, "Alice", password, 400},
		{code, "default", password, 409}, {code, "admin", password, 409},
	} {
		if _, got := register(c.invite, c.name, c.password); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}

	// Used at the same time, an invitation still creates one account.
	var wg sync.WaitGroup
	var mu sync.Mutex
	names := map[string]string{}
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		wg.Go(func() {
			if s, got := register(code, name, password); got == 200 {
				mu.Lock()
				names[name] = s
				mu.Unlock()
			} else if got != 401 {
				t.Errorf("%s: %d", name, got)
			}
		})
	}
	wg.Wait()
	all, _ := Accounts(h.dir)
	if len(names) != 1 || len(all) != 2 {
		t.Fatalf("created %v, accounts %v", names, all)
	}
	var name, session string
	for name, session = range names {
	}
	var st proto.AdminState
	if got := h.call("state", session, nil, &st); got != 200 || st.Account != name || st.MaxDevices != 2 || st.RelayGB != 5 || st.Owner {
		t.Errorf("state: %d %+v", got, st)
	}
	if _, got := register(invite(), name, password); got != 409 {
		t.Errorf("a taken name: %d", got)
	}

	// Only the owner manages accounts.
	for _, action := range []string{"invite", "uninvite", "limit", "suspend", "reset"} {
		for _, s := range []string{session, ""} {
			if got := h.call(action, s, proto.OwnerChange{Account: name}, nil); got == 200 {
				t.Errorf("%s works with session %.5q", action, s)
			}
		}
	}
	if got := h.call("accounts", session, nil, nil); got == 200 {
		t.Error("a user sees all accounts")
	}
	var o proto.OwnerState
	if got := h.call("accounts", owner, nil, &o); got != 200 || len(o.Accounts) != 2 || len(o.Invites) != 2 || o.Invites[0].Account != name || o.Invites[1].Account != "" {
		t.Errorf("accounts: %d %+v", got, o)
	}
	// A revoked invitation and an old one do not work.
	revoked := invite()
	h.call("accounts", owner, nil, &o)
	if got := h.call("uninvite", owner, proto.OwnerChange{Invite: o.Invites[2].ID}, nil); got != 200 {
		t.Errorf("uninvite: %d", got)
	}
	if _, got := register(revoked, "erin", password); got != 401 {
		t.Errorf("a revoked invitation: %d", got)
	}
	old := invites{h.dir, func() time.Time { return time.Now().Add(-inviteLife) }}
	secret, err := old.add("", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, got := register(secret, "erin", password); got != 401 {
		t.Errorf("an old invitation: %d", got)
	}
	if b, _ := os.ReadFile(filepath.Join(h.dir, "invites.json")); strings.Contains(string(b), secret) || strings.Contains(string(b), revoked) {
		t.Error("an invitation is stored readably")
	}
}

func TestChosenPassword(t *testing.T) {
	h := newHosted(t)
	s, err := AddAccount(h.dir, "studio", netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	if _, code := h.signIn("studio", ""); code != 401 {
		t.Errorf("signed in without a password: %d", code)
	}
	random, _ := s.NewAdminPassword()
	session, _ := h.signIn("studio", random)
	change := func(current, next string) int {
		return h.call("password", session, proto.AdminPassword{Current: current, Password: next}, nil)
	}
	if change("wrong", password) != 400 || change(random, "short") != 400 {
		t.Error("changed the password")
	}
	if code := change(random, password); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if code := h.call("state", session, nil, nil); code != 401 {
		t.Errorf("the session outlives the password: %d", code)
	}
	if _, code := h.signIn("studio", random); code != 401 {
		t.Errorf("the old password: %d", code)
	}
	if _, code := h.signIn("studio", password); code != 200 {
		t.Errorf("the new password: %d", code)
	}
	if b, _ := os.ReadFile(s.path()); !strings.Contains(string(b), `"$2a$`) || strings.Contains(string(b), hash(password)) {
		t.Error("the password is not hashed slowly")
	}
}

func TestDeviceLimitAndSuspension(t *testing.T) {
	h := newHosted(t)
	owner := h.owner()
	s, err := AddAccount(h.dir, "studio", netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	set := func(action string, c proto.OwnerChange) int {
		c.Account = "studio"
		return h.call(action, owner, c, nil)
	}
	if set("limit", proto.OwnerChange{Devices: 1}) != 200 || set("limit", proto.OwnerChange{Devices: -1}) != 400 {
		t.Error("limit")
	}
	join := func(name string, n byte) (proto.JoinResponse, error) {
		k, err := s.AddJoinKey(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return s.Join(request(k, name, n))
	}
	d, err := join("a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := join("b", 2); !errors.Is(err, ErrDevices) {
		t.Errorf("over the limit: %v", err)
	}
	set("limit", proto.OwnerChange{})
	if _, err := join("b", 2); err != nil {
		t.Errorf("without a limit: %v", err)
	}

	var p proto.OwnerPassword
	if code := h.call("reset", owner, proto.OwnerChange{Account: "studio"}, &p); code != 200 {
		t.Fatalf("reset: %d", code)
	}
	session, code := h.signIn("studio", p.Password)
	if code != 200 {
		t.Fatalf("the reset password: %d", code)
	}
	set("suspend", proto.OwnerChange{On: true})
	if _, err := s.Sync(d.Token, proto.SyncRequest{}); !errors.Is(err, ErrSuspended) {
		t.Errorf("sync: %v", err)
	}
	if _, err := s.Authenticate(d.Token); !errors.Is(err, ErrSuspended) {
		t.Errorf("relay: %v", err)
	}
	if _, err := join("c", 3); !errors.Is(err, ErrSuspended) {
		t.Errorf("join: %v", err)
	}
	if code := h.call("state", session, nil, nil); code != 401 {
		t.Errorf("session: %d", code)
	}
	if _, code := h.signIn("studio", p.Password); code != http.StatusLocked {
		t.Errorf("sign-in: %d", code)
	}
	if _, code := h.signIn("studio", "wrong"); code != 401 {
		t.Errorf("a stranger learns that the account is suspended: %d", code)
	}
	set("suspend", proto.OwnerChange{})
	if _, err := s.Sync(d.Token, proto.SyncRequest{}); err != nil {
		t.Errorf("after resuming: %v", err)
	}
	for _, action := range []string{"suspend", "limit", "reset"} {
		if code := h.call(action, owner, proto.OwnerChange{Account: DefaultAccount, On: true}, nil); code != 400 {
			t.Errorf("%s of the owner's own account: %d", action, code)
		}
	}
}

func TestMeter(t *testing.T) {
	dir := t.TempDir()
	clock := time.Date(2026, 12, 31, 23, 0, 0, 0, time.Local)
	open := func() *meter {
		m, err := newMeter(dir)
		if err != nil {
			t.Fatal(err)
		}
		m.now = func() time.Time { return clock }
		m.setLimit(1000)
		return m
	}
	m := open()
	m.Add(600)
	if m.Over() {
		t.Error("over too early")
	}
	m.Add(600)
	m.save()
	if !m.Over() || !open().Over() {
		t.Error("the limit does not hold, or not after a restart")
	}
	s := newStoreAt(dir)
	s.now = m.now
	if n, err := s.Relayed(); n != 1200 || err != nil {
		t.Errorf("saved %d %v", n, err)
	}
	m.Add(100)
	m.stop()
	m.Add(100)
	m.save()
	if n, err := s.Relayed(); n != 1300 || err != nil {
		t.Errorf("saved %d %v when stopping", n, err)
	}
	m.setLimit(0)
	if m.Over() {
		t.Error("over without a limit")
	}
	m.setLimit(1000)
	clock = clock.Add(2 * time.Hour)
	if m.Over() || m.bytes() != 0 {
		t.Error("a new month does not start at zero")
	}
	if n, _ := s.Relayed(); n != 0 {
		t.Errorf("last month counts: %d", n)
	}
}

// The limit in the store reaches the relay, also for changes while the server runs.
func TestRelayLimitTakesEffect(t *testing.T) {
	h := newHosted(t)
	owner := h.owner()
	s, err := AddAccount(h.dir, "studio", netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(usage{Month: month(time.Now()), Bytes: 2 * gigabyte})
	if err := os.WriteFile(usagePath(s.dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	over := func(gb int) bool {
		t.Helper()
		if code := h.call("limit", owner, proto.OwnerChange{Account: "studio", RelayGB: gb}, nil); code != 200 {
			t.Fatalf("limit: %d", code)
		}
		// Any device's request makes the server read changed accounts.
		if _, err := h.web.router.find(func(*tenant) bool { return false }); err != nil {
			t.Fatal(err)
		}
		tenant, err := h.web.router.account("studio")
		if err != nil {
			t.Fatal(err)
		}
		return tenant.meter.Over()
	}
	if !over(2) || over(3) || over(0) {
		t.Error("the relay does not follow the limit")
	}
	var o proto.OwnerState
	h.call("accounts", owner, nil, &o)
	if len(o.Accounts) != 2 || o.Accounts[1].Relayed != 2*gigabyte || o.Accounts[0].Relayed != 0 {
		t.Errorf("accounts %+v", o.Accounts)
	}
}

// With all turns taken, a sign-in gets an answer before the server's write timeout.
func TestBusySignIn(t *testing.T) {
	h := newHosted(t)
	for range cap(hashing) {
		hashing <- struct{}{}
	}
	defer func() {
		for range cap(hashing) {
			<-hashing
		}
	}()
	start := time.Now()
	for _, account := range []string{DefaultAccount, "nobody"} {
		if _, code := h.signIn(account, password); code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", account, code)
		}
	}
	if took := time.Since(start); took > 2*hashWait+time.Second {
		t.Errorf("took %v", took)
	}
}
