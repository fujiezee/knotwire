package client

import (
	"net/http"
	"strings"
	"testing"

	"github.com/fujiezee/knotwire/internal/proto"
)

// A device of the network must not be able to try passwords without end. The page's own limit does
// not help, because a device can also ask the server directly.
func TestDeviceCannotGuessPassword(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	password, err := n.store.NewAdminPassword()
	if err != nil {
		t.Fatal(err)
	}
	bad, good := n.browser(t, n.store, "bad"), n.browser(t, n.store, "good")
	for range 10 {
		bad.expect(http.StatusUnauthorized, "sign-in", proto.AdminSignIn{Password: "wrong"})
	}
	bad.expect(http.StatusTooManyRequests, "sign-in", proto.AdminSignIn{Password: "wrong"})
	bad.expect(http.StatusTooManyRequests, "sign-in", proto.AdminSignIn{Password: password})
	good.expect(http.StatusOK, "sign-in", proto.AdminSignIn{Password: password})
	for range 10 {
		good.expect(http.StatusBadRequest, "password", proto.AdminPassword{Current: "wrong", Password: "a long password"})
	}
	good.expect(http.StatusTooManyRequests, "password", proto.AdminPassword{Current: password, Password: "a long password"})
}

// The page passes on admin actions only. Otherwise anyone on this computer could use the device's
// token for other requests, without the password.
func TestPagePassesOnlyActions(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	b := n.browser(t, n.store, "laptop")
	n.browser(t, n.store, "nas")
	for _, action := range []string{"..%2Fsync", "..%2f..%2fv1%2fsync", "%2e%2e%2fsync", "state%3Fx"} {
		if code, text := b.do(action, nil, nil); code != http.StatusNotFound || strings.Contains(text, "nas") {
			t.Errorf("%s: %d %s", action, code, text)
		}
	}
}
