package control

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

func newStore(t *testing.T, network string) *Store {
	t.Helper()
	s, err := Init(t.TempDir(), netip.MustParsePrefix(network))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(secret, name string, n byte) proto.JoinRequest {
	k := make([]byte, 32)
	k[0] = n
	return proto.JoinRequest{Secret: secret, Name: name, PublicKey: base64.StdEncoding.EncodeToString(k)}
}

func join(t *testing.T, s *Store, name string, n byte) (proto.JoinResponse, error) {
	t.Helper()
	secret, err := s.AddJoinKey(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return s.Join(request(secret, name, n))
}

func TestJoinKeyWorksOnceEvenInParallel(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	secret, _ := s.AddJoinKey(time.Minute)
	var wg sync.WaitGroup
	results := make(chan error, 20)
	for i := range 20 {
		wg.Go(func() { _, err := s.Join(request(secret, "d", byte(i))); results <- err })
	}
	wg.Wait()
	close(results)
	joined := 0
	for err := range results {
		if err == nil {
			joined++
		} else if !errors.Is(err, ErrBadJoinKey) {
			t.Error(err)
		}
	}
	if joined != 1 {
		t.Fatalf("%d devices joined with one key", joined)
	}
}

func TestJoinKeyExpires(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	secret, _ := s.AddJoinKey(time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if _, err := s.Join(request(secret, "d", 1)); !errors.Is(err, ErrBadJoinKey) {
		t.Fatalf("got %v", err)
	}
}

func TestAddresses(t *testing.T) {
	s := newStore(t, "10.77.0.0/29") // six usable addresses
	var first proto.JoinResponse
	for i := range byte(6) {
		r, err := join(t, s, "d", i)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = r
		}
	}
	if _, err := join(t, s, "d", 9); !errors.Is(err, ErrFull) {
		t.Fatalf("got %v", err)
	}
	if err := s.Remove("d"); err != nil {
		t.Fatal(err)
	}
	if r, err := join(t, s, "again", 9); err != nil || r.Address != first.Address {
		t.Fatalf("got %v, %v", r.Address, err)
	}
	devices, _ := s.Devices()
	names := map[string]bool{}
	for _, d := range devices {
		if names[d.Name] || d.Address.String() == "10.77.0.0" || d.Address.String() == "10.77.0.7" {
			t.Errorf("bad device %+v", d)
		}
		names[d.Name] = true
	}
}

func TestSecretsAreNotStored(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	r, err := join(t, s, "d", 1)
	if err != nil {
		t.Fatal(err)
	}
	pending, _ := s.AddJoinKey(time.Minute)
	path := filepath.Join(s.dir, "network.json")
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), r.Token) || strings.Contains(string(b), pending) {
		t.Error("a secret is stored as plain text")
	}
	if i, _ := os.Stat(path); i.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", i.Mode())
	}
}

func TestNetworkRange(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/8", "10.77.0.1/16", "100.64.0.0/16", "fd00::/64"} {
		if ValidateNetwork(netip.MustParsePrefix(bad)) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
