package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardAndRemoval(t *testing.T) {
	var removed atomic.Bool
	s := NewServer(func(r *http.Request) (Key, error) {
		id := r.Header.Get("Authorization")
		if id == "" || id == "b" && removed.Load() {
			return Key{}, errors.New("no")
		}
		return Key{id[0]}, nil
	})
	s.recheck = 20 * time.Millisecond
	srv := httptest.NewServer(s)
	defer srv.Close()

	type msg struct {
		from Key
		data string
	}
	start := func(id string) (*Client, chan msg) {
		got := make(chan msg, 10)
		c := NewClient(func(ctx context.Context) (net.Conn, *bufio.Reader, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			if err != nil {
				return nil, nil, err
			}
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", id, Protocol)
			r := bufio.NewReader(conn)
			resp, err := http.ReadResponse(r, nil)
			if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				conn.Close()
				return nil, nil, errors.New("refused")
			}
			return conn, r, nil
		}, func(k Key, b []byte) { got <- msg{k, string(b)} })
		go c.Run(t.Context())
		wait(t, "connect", c.Connected)
		return c, got
	}
	a, _ := start("a")
	b, gotB := start("b")
	a.Send(Key{'b'}, make([]byte, MaxPacket+1)) // dropped, not fatal
	a.Send(Key{'z'}, []byte("nobody"))
	a.Send(Key{'b'}, []byte("hello"))
	select {
	case m := <-gotB:
		if m.from != (Key{'a'}) || m.data != "hello" {
			t.Fatalf("got %v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived")
	}
	removed.Store(true)
	wait(t, "disconnect", func() bool { return !b.Connected() })
	time.Sleep(50 * time.Millisecond)
	if b.Connected() || !a.Connected() {
		t.Fatal("only the removed device should lose the relay")
	}
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout: " + what)
		}
	}
}
