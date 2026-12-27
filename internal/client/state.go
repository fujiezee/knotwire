package client

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/proto"
)

// State is what a device keeps after joining. It contains secrets.
type State struct {
	Server      string       `json:"server"`
	Fingerprint string       `json:"fingerprint"`
	Token       string       `json:"token"`
	PrivateKey  string       `json:"private_key"`
	Name        string       `json:"name"`
	Address     netip.Addr   `json:"address"`
	Network     netip.Prefix `json:"network"`

	Offers       []netip.Prefix `json:"offers,omitempty"`
	AcceptRoutes bool           `json:"accept_routes,omitempty"`
	NoNames      bool           `json:"no_names,omitempty"`
}

// DefaultPath is in the home folder of the person who runs the command, also under sudo.
func DefaultPath() string {
	home, _ := os.UserHomeDir()
	if name := os.Getenv("SUDO_USER"); name != "" && os.Geteuid() == 0 {
		if u, err := user.Lookup(name); err == nil {
			home = u.HomeDir
		}
	}
	return filepath.Join(home, ".knotwire", "device.json")
}

func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this device has not joined a network; run knotwire join first")
	}
	if err != nil {
		return nil, err
	}
	s := new(State)
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, s.check()
}

// check refuses addresses that could redirect traffic outside a private network.
func (s *State) check() error {
	if err := control.ValidateNetwork(s.Network); err != nil {
		return err
	}
	if !s.Network.Contains(s.Address) {
		return fmt.Errorf("address %s is outside network %s", s.Address, s.Network)
	}
	return nil
}

func (s *State) API() (*API, error) {
	var fp [sha256.Size]byte
	b, err := base64.RawURLEncoding.DecodeString(s.Fingerprint)
	if err != nil || len(b) != len(fp) {
		return nil, errors.New("the saved server fingerprint is damaged")
	}
	copy(fp[:], b)
	return NewAPI(s.Server, fp, s.Token)
}

// Join creates this device's key pair, registers the public half and saves the result.
func Join(ctx context.Context, path, server, name, joinKey string) (*State, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("this device has already joined a network (%s)", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	secret, fp, err := proto.DecodeJoinKey(joinKey)
	if err != nil {
		return nil, err
	}
	api, err := NewAPI(server, fp, "")
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	r, err := api.Join(ctx, proto.JoinRequest{
		Secret: secret, Name: name, PublicKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	})
	if err != nil {
		return nil, err
	}
	s := &State{
		Server: api.base, Fingerprint: base64.RawURLEncoding.EncodeToString(fp[:]), Token: r.Token,
		PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes()),
		Name:       name, Address: r.Address, Network: r.Network,
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	return s, s.save(path)
}

// Save writes changed settings. A running client picks them up by itself.
func (s *State) Save(path string) error {
	old, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := s.save(path); err != nil {
		return err
	}
	// With sudo the file must still belong to the person who joined.
	if o, ok := old.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		return os.Lchown(path, int(o.Uid), int(o.Gid))
	}
	return nil
}

func (s *State) save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return control.WriteFile(path, b)
}

func (s *State) Settings() engine.Settings {
	return engine.Settings{Offers: s.Offers, AcceptRoutes: s.AcceptRoutes, NoNames: s.NoNames}
}
