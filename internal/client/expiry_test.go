package client

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestExpiredDevice(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	a, stackA, _, _ := n.device(t, "a", true)
	_, stackB, _, doneB := n.device(t, "b", true)
	l, err := stackA.ListenTCPAddrPort(netip.AddrPortFrom(a.Address, 80))
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	reach := func() bool { _, err := get(stackB, a.Address, 5*time.Second); return err == nil }

	wait(t, "the tunnel", reach)
	if err := n.store.Renew("b", time.Millisecond, false); err != nil {
		t.Fatal(err)
	}
	wait(t, "access to end", func() bool { return !reach() })
	select {
	case err := <-doneB:
		t.Fatalf("the expired client stopped: %v", err)
	default:
	}
	if err := n.store.Renew("b", 0, false); err != nil {
		t.Fatal(err)
	}
	wait(t, "access to return", reach)
}
