package transport

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/fujiezee/knotwire/internal/relay"
)

// slow delays everything that is read, as a distant relay does.
func slow(r io.Reader, delay time.Duration) io.Reader {
	type chunk struct {
		b  []byte
		at time.Time
	}
	chunks := make(chan chunk, 1000)
	go func() {
		defer close(chunks)
		for {
			b := make([]byte, 4096)
			n, err := r.Read(b)
			if err != nil {
				return
			}
			chunks <- chunk{b[:n], time.Now().Add(delay)}
		}
	}()
	out, in := io.Pipe()
	go func() {
		defer in.Close()
		for c := range chunks {
			time.Sleep(time.Until(c.at))
			in.Write(c.b)
		}
	}()
	return out
}

func TestSimultaneousHandshakes(t *testing.T) {
	srv := httptest.NewServer(relay.NewServer(func(r *http.Request) (relay.Key, error) {
		b, err := hex.DecodeString(r.Header.Get("Authorization"))
		return relay.Key(b), err
	}))
	defer srv.Close()

	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late=%v", late), func(t *testing.T) {
			var keys [2]*ecdh.PrivateKey
			var ts [2]*Transport
			var devs [2]*device.Device
			for i := range keys {
				keys[i], _ = ecdh.X25519().GenerateKey(rand.Reader)
			}
			public := func(i int) string { return hex.EncodeToString(keys[i].PublicKey().Bytes()) }
			if public(0) < public(1) {
				keys[0], keys[1] = keys[1], keys[0] // the first one holds back
			}
			start := func(i int) {
				ts[i] = New(keys[i], Config{RelayOnly: true, DialRelay: func(ctx context.Context) (net.Conn, *bufio.Reader, error) {
					c, err := net.Dial("tcp", srv.Listener.Addr().String())
					if err != nil {
						return nil, nil, err
					}
					fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", public(i), relay.Protocol)
					r := bufio.NewReader(c)
					if _, err := http.ReadResponse(r, nil); err != nil {
						return nil, nil, err
					}
					return c, bufio.NewReader(slow(r, 400*time.Millisecond)), nil
				}})
				if err := ts[i].SetPeers(map[Key][]netip.AddrPort{Key(keys[1-i].PublicKey().Bytes()): nil}); err != nil {
					t.Fatal(err)
				}
				ts[i].Start()
				t.Cleanup(ts[i].Stop)
				for end := time.Now().Add(5 * time.Second); !ts[i].relay.Connected(); time.Sleep(5 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("no relay")
					}
				}
			}
			up := func(i int) {
				devs[i] = device.NewDevice(tuntest.NewChannelTUN().TUN(), ts[i], device.NewLogger(device.LogLevelSilent, ""))
				t.Cleanup(devs[i].Close)
				err := devs[i].IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\nallowed_ip=10.0.0.0/8\n", keys[i].Bytes(), public(1-i), public(1-i)))
				if err == nil {
					err = devs[i].Up()
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			began := time.Now()
			if late { // the first one's handshake is lost, and the other's must get through soon
				start(0)
				up(0)
				time.Sleep(200 * time.Millisecond)
				start(1)
				up(1)
			} else {
				start(0)
				start(1)
				began = time.Now()
				up(0)
				up(1)
			}
			for i := range devs {
				for {
					s, err := devs[i].IpcGet()
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(s, "last_handshake_time_sec=0\n") {
						break
					}
					if time.Since(began) > 4500*time.Millisecond { // before WireGuard's next attempt
						t.Fatal("no connection at the first attempt")
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
		})
	}
}
