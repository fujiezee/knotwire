// Package proto holds the messages and key formats shared by the client and the server.
package proto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const (
	PathJoin = "/v1/join"
	PathSync = "/v1/sync"

	joinKeyPrefix = "kw-"
	secretLen     = 32
	// MaxEndpoints limits how many addresses one device may advertise.
	MaxEndpoints = 16
)

type JoinRequest struct {
	Secret    string `json:"secret"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

type JoinResponse struct {
	Token   string       `json:"token"`
	Address netip.Addr   `json:"address"`
	Network netip.Prefix `json:"network"`
}

type SyncRequest struct {
	Endpoints []netip.AddrPort `json:"endpoints"`
	// Filters says that this client enforces access rules.
	Filters bool `json:"filters"`
	// Offers are the networks this device can forward to.
	Offers []netip.Prefix `json:"offers,omitempty"`
	// RouteTools says that this client enforces Limits and answers Probes.
	RouteTools bool `json:"route_tools,omitempty"`
	// Results answer earlier probes.
	Results []ProbeResult `json:"results,omitempty"`
}

type SyncResponse struct {
	Peers  []Peer `json:"peers"`
	Access Access `json:"access"`
	// Routes are the receiver's own offers that the owner approved.
	Routes []netip.Prefix `json:"routes,omitempty"`
	// Limits are the routes that only some devices may use.
	Limits []RouteLimit `json:"limits,omitempty"`
	Probes []Probe      `json:"probes,omitempty"`
	// Expires is when the receiver loses access. Zero means never.
	Expires time.Time `json:"expires,omitzero"`
}

type Peer struct {
	Name      string           `json:"name"`
	PublicKey string           `json:"public_key"`
	Address   netip.Addr       `json:"address"`
	Endpoints []netip.AddrPort `json:"endpoints"`
	LastSeen  time.Time        `json:"last_seen"`
	// Routes are the networks behind this peer.
	Routes []netip.Prefix `json:"routes,omitempty"`
}

// NewSecret returns 256 random bits as text.
func NewSecret() string {
	b := make([]byte, secretLen)
	rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// EncodeJoinKey packs the one-time secret with the server certificate's fingerprint, so a
// client can check it is talking to the right server before it sends the secret.
func EncodeJoinKey(secret string, fingerprint [sha256.Size]byte) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != secretLen {
		return "", errors.New("invalid secret")
	}
	return joinKeyPrefix + base64.RawURLEncoding.EncodeToString(append(raw, fingerprint[:]...)), nil
}

// SplitJoinKey separates a key from the server's address, which may follow it after an @.
func SplitJoinKey(s string) (key, server string) {
	key, server, _ = strings.Cut(strings.TrimSpace(s), "@")
	return key, server
}

func DecodeJoinKey(key string) (secret string, fingerprint [sha256.Size]byte, err error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(key), joinKeyPrefix)
	raw, decErr := base64.RawURLEncoding.DecodeString(body)
	if !ok || decErr != nil || len(raw) != secretLen+sha256.Size {
		return "", fingerprint, errors.New("this is not a valid join key")
	}
	copy(fingerprint[:], raw[secretLen:])
	return base64.RawURLEncoding.EncodeToString(raw[:secretLen]), fingerprint, nil
}

// ParsePublicKey checks that s is a 32-byte key in standard base64 and returns the bytes.
func ParsePublicKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid public key")
	}
	return b, nil
}
