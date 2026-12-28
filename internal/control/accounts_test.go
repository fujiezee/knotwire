package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestAccountsAreSeparate(t *testing.T) {
	dir := t.TempDir()
	network := netip.MustParsePrefix("10.77.0.0/16")
	home, err := Init(dir, network)
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(dir)
	call := func(method, path, token string, in, out any) int {
		t.Helper()
		b, _ := json.Marshal(in)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusOK && out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code
	}
	key := func(s *Store) string {
		t.Helper()
		k, err := s.AddJoinKey(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	join := func(secret, name string, n byte) (r proto.JoinResponse, code int) {
		code = call("POST", proto.PathJoin, "", request(secret, name, n), &r)
		return r, code
	}
	names := func(token string) (out []string) {
		t.Helper()
		var r proto.SyncResponse
		if code := call("POST", proto.PathSync, token, proto.SyncRequest{Filters: true, RouteTools: true}, &r); code != http.StatusOK {
			t.Fatalf("sync: %d", code)
		}
		for _, p := range r.Peers {
			out = append(out, p.Name)
		}
		return out
	}

	a1, _ := join(key(home), "laptop", 1)
	join(key(home), "nas", 2)
	// Added while the server runs, with the same range, name and public key.
	studio, err := AddAccount(dir, "studio", network)
	if err != nil {
		t.Fatal(err)
	}
	b1, code := join(key(studio), "laptop", 1)
	if code != http.StatusOK || b1.Address != a1.Address {
		t.Fatalf("join: %d %+v", code, b1)
	}
	join(key(studio), "printer", 3)
	if got := names(a1.Token); !slices.Equal(got, []string{"nas"}) {
		t.Errorf("default sees %v", got)
	}
	if got := names(b1.Token); !slices.Equal(got, []string{"printer"}) {
		t.Errorf("studio sees %v", got)
	}

	used := key(studio)
	join(used, "once", 4)
	if _, code := join(used, "twice", 5); code != http.StatusUnauthorized {
		t.Errorf("a used key: %d", code)
	}
	if code := call("POST", proto.PathSync, "wrong", proto.SyncRequest{}, nil); code != http.StatusUnauthorized {
		t.Errorf("a wrong token: %d", code)
	}
	if code := call("POST", proto.PathSync, "", proto.SyncRequest{}, nil); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}

	// Settings of one account do not touch the other.
	if err := studio.Restrict(true); err != nil {
		t.Fatal(err)
	}
	if len(names(b1.Token)) != 0 || len(names(a1.Token)) != 1 {
		t.Error("the restriction applies to the wrong account")
	}
	if err := studio.Remove("laptop"); err != nil {
		t.Fatal(err)
	}
	if code := call("GET", proto.PathSync, b1.Token, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("a removed device: %d", code)
	}
	if len(names(a1.Token)) != 1 {
		t.Error("removed from the wrong account")
	}
	// A check covers the device's own account only.
	var c proto.CheckResponse
	call("POST", proto.PathCheck, a1.Token, proto.CheckRequest{To: netip.MustParseAddrPort("10.77.0.3:22")}, &c)
	if len(c.Steps) != 1 || c.Steps[0].OK {
		t.Errorf("check of another account's device: %+v", c)
	}

	// Damage to one account leaves the others running.
	if err := os.WriteFile(filepath.Join(dir, "accounts", "studio", "network.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(names(a1.Token)) != 1 {
		t.Error("a damaged account stops the others")
	}
}

func TestAccountNames(t *testing.T) {
	dir := t.TempDir()
	network := netip.MustParsePrefix("10.77.0.0/16")
	for _, bad := range []string{"", "default", "../x", "a/b", "A", "a.b", "."} {
		if _, err := AddAccount(dir, bad, network); err == nil {
			t.Errorf("added %q", bad)
		}
		if bad != DefaultAccount {
			if _, err := OpenAccount(dir, bad); err == nil || os.IsNotExist(err) {
				t.Errorf("opened %q: %v", bad, err)
			}
		}
	}
	if _, err := OpenAccount(dir, "missing"); !os.IsNotExist(err) {
		t.Errorf("missing account: %v", err)
	}
	if _, err := AddAccount(dir, "studio", network); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAccount(dir, "studio", network); err == nil {
		t.Error("replaced an account")
	}
	os.MkdirAll(filepath.Join(dir, "accounts", "unfinished"), 0o700)
	if got, err := Accounts(dir); err != nil || !slices.Equal(got, []string{"studio"}) {
		t.Errorf("accounts %v %v", got, err)
	}
	if info, _ := os.Stat(filepath.Join(dir, "accounts")); info.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", info.Mode())
	}
}
