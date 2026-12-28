package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/fujiezee/knotwire/internal/proto"
)

// DefaultAccount owns the network that Init creates in the data folder itself. Others have
// their own folder below it.
const DefaultAccount = "default"

func accountDir(dir, name string) string {
	if name == DefaultAccount {
		return dir
	}
	return filepath.Join(dir, "accounts", name)
}

// AddAccount creates an account with its own network.
func AddAccount(dir, name string, network netip.Prefix) (*Store, error) {
	if !validName.MatchString(name) || name == DefaultAccount {
		return nil, errors.New("an account name has up to 63 lowercase letters, digits and hyphens, and is not \"default\"")
	}
	s, err := Init(accountDir(dir, name), network)
	if errors.Is(err, errExists) {
		return nil, fmt.Errorf("the account %s already exists", name)
	}
	return s, err
}

func OpenAccount(dir, name string) (*Store, error) {
	if !validName.MatchString(name) { // the name becomes part of a path
		return nil, errors.New("invalid account name")
	}
	s := newStoreAt(accountDir(dir, name))
	if _, err := os.Stat(s.path()); err != nil {
		return nil, err
	}
	return s, s.view(func(*state) error { return nil })
}

// Accounts lists the accounts in a data folder.
func Accounts(dir string) (names []string, err error) {
	exists := func(name string) bool {
		_, err := os.Stat(newStoreAt(accountDir(dir, name)).path())
		return err == nil
	}
	if exists(DefaultAccount) {
		names = append(names, DefaultAccount)
	}
	list, err := os.ReadDir(filepath.Join(dir, "accounts"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range list {
		if validName.MatchString(e.Name()) && e.Name() != DefaultAccount && exists(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// tenant serves one account. It has its own relay and checks, so nothing passes between accounts.
type tenant struct {
	store   *Store
	handler http.Handler
	admin   *admin
	meter   *meter

	file    os.FileInfo // the version of the store that the hashes come from
	devices map[string]bool
	keys    map[string]bool
}

// refresh reads the hashes again if the store has changed. Each change makes a new file.
func (t *tenant) refresh() error {
	f, err := os.Open(t.store.path())
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || t.file != nil && os.SameFile(info, t.file) && info.ModTime().Equal(t.file.ModTime()) && info.Size() == t.file.Size() {
		return err
	}
	var st state
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return err
	}
	t.meter.setLimit(int64(st.Limits.RelayGB) * gigabyte)
	t.file, t.devices, t.keys = info, map[string]bool{}, map[string]bool{}
	for _, d := range st.Devices {
		t.devices[d.TokenHash] = true
	}
	for _, k := range st.JoinKeys {
		t.keys[k.Hash] = true
	}
	return nil
}

// router passes each request to the account that its token or join key belongs to. The
// account's own handler then checks the secret again.
type router struct {
	dir     string
	mu      sync.Mutex
	tenants map[string]*tenant
}

// Handler serves all accounts in a data folder, including those added later.
func Handler(dir string) http.Handler { return &router{dir: dir, tenants: map[string]*tenant{}} }

// Stop saves what a handler from Handler still keeps in memory. Call it after the server has stopped.
func Stop(h http.Handler) {
	r := h.(*router)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.tenants {
		t.meter.stop()
	}
}

func (r *router) find(has func(*tenant) bool) (http.Handler, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	names, err := r.load()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		t := r.tenants[name]
		if err := t.refresh(); err != nil {
			// One damaged account must not stop the others.
			log.Printf("account %s: %v", name, err)
			continue
		}
		if has(t) {
			return t.handler, nil
		}
	}
	return nil, nil
}

// account returns nil if there is no such account.
func (r *router) account(name string) (*tenant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.load()
	return r.tenants[name], err
}

// load matches the tenants with the accounts in the data folder.
func (r *router) load() ([]string, error) {
	names, err := Accounts(r.dir)
	if err != nil {
		return nil, err
	}
	for name := range r.tenants {
		if !slices.Contains(names, name) {
			delete(r.tenants, name)
		}
	}
	for _, name := range names {
		t := r.tenants[name]
		if t == nil {
			s := newStoreAt(accountDir(r.dir, name))
			m, err := newMeter(s.dir)
			if err != nil {
				// Count from zero rather than stop the account.
				log.Printf("account %s: relayed traffic: %v", name, err)
			}
			t = &tenant{store: s, meter: m}
			t.handler, t.admin = handler(s, name, m)
			if name == DefaultAccount {
				t.admin.router = r
			}
			r.tenants[name] = t
		}
	}
	return names, nil
}

func (r *router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if strings.HasPrefix(req.URL.Path, proto.PathWeb) {
		r.serveWeb(w, req)
		return
	}
	refused := ErrNotFound
	token := hash(bearer(req))
	has := func(t *tenant) bool { return t.devices[token] }
	if req.URL.Path == proto.PathJoin {
		b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
		var join proto.JoinRequest
		if err != nil || json.Unmarshal(b, &join) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(b))
		secret := hash(join.Secret)
		refused, has = ErrBadJoinKey, func(t *tenant) bool { return t.keys[secret] }
	}
	h, err := r.find(has)
	if err == nil && h == nil {
		err = refused
	}
	if err != nil {
		reply(w, nil, err)
		return
	}
	h.ServeHTTP(w, req)
}
