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

type testMeter struct{ used, limit atomic.Int64 }

func (m *testMeter) Over() bool { return m.used.Load() >= m.limit.Load() }
func (m *testMeter) Add(n int)  { m.used.Add(int64(n)) }

func TestMeter(t *testing.T) {
	s := NewServer(func(r *http.Request) (Key, error) { return Key{r.Header.Get("Authorization")[0]}, nil })
	m := &testMeter{}
	m.limit.Store(100)
	s.Meter = m
	srv := httptest.NewServer(s)
	defer srv.Close()
	got := make(chan int, 10)
	start := func(id string) *Client {
		c := NewClient(func(ctx context.Context) (net.Conn, *bufio.Reader, error) {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				return nil, nil, err
			}
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", id, Protocol)
			r := bufio.NewReader(conn)
			_, err = http.ReadResponse(r, nil)
			return conn, r, err
		}, func(_ Key, b []byte) { got <- len(b) })
		go c.Run(t.Context())
		wait(t, "connect", c.Connected)
		return c
	}
	a := start("a")
	start("b")
	for n := range 3 {
		a.Send(Key{'b'}, make([]byte, 40+n)) // 34 more on the wire
	}
	for _, want := range []int{40, 41} {
		if n := <-got; n != want {
			t.Errorf("got %d bytes, want %d", n, want)
		}
	}
	select {
	case <-got:
		t.Error("the relay continues over the limit")
	case <-time.After(300 * time.Millisecond):
	}
	if n := m.used.Load(); n != 40+41+68 {
		t.Errorf("counted %d", n)
	}
	a.Send(Key{'c'}, make([]byte, 40)) // nobody there
	m.limit.Store(1000)
	a.Send(Key{'b'}, make([]byte, 50))
	if n := <-got; n != 50 {
		t.Errorf("after the limit changed: %d", n)
	}
}
