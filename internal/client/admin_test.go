package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/admin"
	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
)

// browser opens the admin page of a new device in the account that s belongs to.
type browser struct {
	t    *testing.T
	http *http.Client
	url  string
}

func (n *testNet) browser(t *testing.T, s *control.Store, name string) *browser {
	t.Helper()
	secret, err := s.AddJoinKey(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key, err := proto.EncodeJoinKey(secret, n.fp)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Join(t.Context(), t.TempDir()+"/device.json", n.addr, name, key)
	if err != nil {
		t.Fatal(err)
	}
	api, err := st.API()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Sync(t.Context(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = admin.Handler(srv.Listener.Addr().String(), Admin{State: st, API: api})
	srv.Start()
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &browser{t, &http.Client{Jar: jar}, srv.URL}
}

// do returns the status and the text of the answer. A nil body makes a GET request.
func (b *browser) do(action string, body any, change func(*http.Request)) (int, string) {
	b.t.Helper()
	method, text := http.MethodGet, ""
	if body != nil {
		j, _ := json.Marshal(body)
		method, text = http.MethodPost, string(j)
	}
	r, _ := http.NewRequest(method, b.url+"/api/"+action, strings.NewReader(text))
	if change != nil {
		change(r)
	}
	resp, err := b.http.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (b *browser) expect(want int, action string, body any) string {
	b.t.Helper()
	code, text := b.do(action, body, nil)
	if code != want {
		b.t.Fatalf("%s: %d %s", action, code, text)
	}
	return text
}

func TestAdminPage(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	studio, err := control.AddAccount(n.dir, "studio", netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	home, other := n.browser(t, n.store, "laptop"), n.browser(t, studio, "secret-laptop")
	any := proto.AdminChange{}

	// Without a password set, nobody gets in.
	home.expect(401, "sign-in", proto.AdminSignIn{})
	password, err := n.store.NewAdminPassword()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"key", "renew", "remove", "route", "allow", "disallow", "restrict", "check"} {
		home.expect(401, action, any)
	}
	home.expect(401, "state", nil)
	home.expect(401, "sign-in", proto.AdminSignIn{Password: "wrong"})
	other.expect(401, "sign-in", proto.AdminSignIn{Password: password})
	if text := home.expect(200, "sign-in", proto.AdminSignIn{Password: password}); strings.Contains(text, "session") {
		t.Error("scripts can read the session")
	}

	text := home.expect(200, "state", nil)
	if strings.Contains(text, "secret-laptop") || !strings.Contains(text, `"laptop"`) {
		t.Errorf("state %s", text)
	}
	if strings.Contains(text, "hash") || strings.Contains(text, "token") {
		t.Errorf("the page receives secrets: %s", text)
	}

	// The key works for joining, and only in this account.
	var k struct{ Key, Server string }
	json.Unmarshal([]byte(home.expect(200, "key", any)), &k)
	if _, err := Join(t.Context(), t.TempDir()+"/device.json", k.Server, "nas", k.Key); err != nil {
		t.Fatal(err)
	}
	if text := home.expect(200, "state", nil); !strings.Contains(text, `"nas"`) {
		t.Error("the new device is missing")
	}

	rule := proto.AdminRule{From: "laptop", To: "nas", Ports: "tcp/22"}
	home.expect(400, "allow", proto.AdminChange{Rule: proto.AdminRule{From: "laptop", To: "nas", Ports: "22"}})
	home.expect(200, "allow", proto.AdminChange{Rule: rule})
	home.expect(200, "restrict", proto.AdminChange{On: true})
	check := func(to string) string {
		return home.expect(200, "check", proto.AdminChange{Device: "laptop", To: netip.MustParseAddrPort(to)})
	}
	if !strings.Contains(check("10.77.0.2:22"), "a rule allows") || !strings.Contains(check("10.77.0.2:23"), "no rule") {
		t.Error("wrong check")
	}
	home.expect(200, "disallow", proto.AdminChange{Rule: rule})
	home.expect(400, "disallow", proto.AdminChange{Rule: rule})
	home.expect(200, "restrict", any)
	home.expect(400, "route", proto.AdminChange{Device: "nas", Network: netip.MustParsePrefix("192.168.5.0/24"), Approve: true, Limited: true})
	home.expect(200, "renew", proto.AdminChange{Device: "nas", Days: 3})
	home.expect(400, "renew", proto.AdminChange{Device: "nas", Days: -1})
	home.expect(400, "remove", proto.AdminChange{Device: "secret-laptop"})
	home.expect(200, "remove", proto.AdminChange{Device: "nas"})

	// Other websites in the same browser.
	for what, change := range map[string]func(*http.Request){
		"another origin": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"an old browser": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"rebound domain": func(r *http.Request) { r.Host = "evil.example" },
	} {
		if code, _ := home.do("restrict", proto.AdminChange{On: true}, change); code != 403 && code != 421 {
			t.Errorf("%s: %d", what, code)
		}
	}
	if code, _ := home.do("state", nil, func(r *http.Request) { r.Host = "evil.example" }); code != 421 {
		t.Errorf("state for a rebound domain: %d", code)
	}
	if restricted, _, _, _ := n.store.Rules(); restricted {
		t.Error("another website changed the network")
	}

	// A session belongs to one device, and ends with the password.
	second := n.browser(t, n.store, "phone")
	second.expect(200, "sign-in", proto.AdminSignIn{Password: password})
	second.expect(200, "sign-out", any)
	second.expect(401, "state", nil)
	if _, err := n.store.NewAdminPassword(); err != nil {
		t.Fatal(err)
	}
	home.expect(401, "state", nil)

	r, err := http.Get(home.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("page: %d %v", r.StatusCode, r.Header)
	}
}
