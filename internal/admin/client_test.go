package admin

import "testing"

func TestClient(t *testing.T) {
	a := client("[2001:db8:1:2::3]:1")
	if a != client("[2001:db8:1:2:9::9]:2") || a == client("[2001:db8:1:3::3]:1") || client("[::ffff:192.0.2.1]:1") != client("192.0.2.1:2") {
		t.Error("wrong client")
	}
}
