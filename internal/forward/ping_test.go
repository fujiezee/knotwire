package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func request(data string) []byte {
	m := append([]byte{echoRequest, 0, 0, 0, 0x12, 0x34, 0, 7}, data...)
	binary.BigEndian.PutUint16(m[2:], checksum(m))
	b := make([]byte, ipHeader, 100)
	b[0], b[8], b[9] = 0x45, 64, icmpProtocol
	binary.BigEndian.PutUint16(b[2:], uint16(ipHeader+len(m)))
	copy(b[12:], []byte{10, 77, 0, 2})
	copy(b[16:], []byte{192, 168, 5, 10})
	return append(b, m...)
}

func TestPing(t *testing.T) {
	var behave atomic.Value // of func(c net.Conn, m []byte)
	f, err := New(1280, func(_ context.Context, network string, to netip.AddrPort) (net.Conn, error) {
		if network != "icmp" || to.Addr().String() != "192.168.5.10" {
			return nil, errors.New("unexpected connection")
		}
		here, there := net.Pipe()
		go func() {
			b := make([]byte, 2000)
			n, err := there.Read(b)
			if err == nil && checksum(b[:n]) == 0 {
				behave.Load().(func(net.Conn, []byte))(there, b[:n])
			}
		}()
		return here, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := make(chan []byte, 4)
	go func() {
		for {
			b := make([]byte, 2000)
			n := f.Out(b)
			if n == 0 {
				return
			}
			got <- b[:n]
		}
	}()
	answers := func(b []byte) []byte {
		f.In(b)
		select {
		case r := <-got:
			return r
		case <-time.After(300 * time.Millisecond):
			return nil
		}
	}
	reply := func(m []byte) []byte { r := bytes.Clone(m); r[0] = echoReply; return r }

	behave.Store(func(c net.Conn, m []byte) {
		other := reply(m)
		other[4]++
		c.Write(m)     // our own request, as seen when pinging this device
		c.Write(other) // the answer to someone else
		c.Write(reply(m))
	})
	in := request("some data")
	r := answers(in)
	if r == nil {
		t.Fatal("no answer")
	}
	if !bytes.Equal(r[12:16], in[16:20]) || !bytes.Equal(r[16:20], in[12:16]) || r[ipHeader] != echoReply ||
		!bytes.Equal(r[ipHeader+4:], in[ipHeader+4:]) || checksum(r[:ipHeader]) != 0 || checksum(r[ipHeader:]) != 0 {
		t.Errorf("wrong answer % x", r)
	}

	behave.Store(func(c net.Conn, m []byte) { other := reply(m); other[5]++; c.Write(other); c.Write([]byte{0}) })
	if answers(request("x")) != nil {
		t.Error("answered for a silent machine")
	}
	behave.Store(func(c net.Conn, m []byte) { c.Write(reply(m)) })
	fragment := request("x")
	fragment[6] = 0x20
	short := request("x")
	short[3] = 24
	kind := request("x")
	kind[ipHeader] = 13
	for _, b := range [][]byte{fragment, short, kind} {
		if answers(b) != nil {
			t.Errorf("answered % x", b)
		}
	}
	if answers(request("")) == nil {
		t.Error("no answer to an empty ping")
	}
}

// The system's own ICMP connections, which only root may open.
func TestSystemPing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	f, err := New(1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !f.echo(netip.MustParseAddr("127.0.0.1"), []byte("some data")) {
		t.Error("no answer from this device")
	}
}
