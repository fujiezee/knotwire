package transport

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
)

// Probes find out which addresses reach a peer. They carry no user data. Each is authenticated
// with a key that only the two devices can derive from their WireGuard keys:
//
//	magic (6) | kind (1) | sender's public key (32) | transaction (12) | HMAC-SHA256 (32)
const (
	kindPing = 1
	kindPong = 2

	txLen    = 12
	probeLen = len(magic) + 1 + 32 + txLen + sha256.Size
)

const magic = "\xffknot\x01"

type tx [txLen]byte

func newTx() (t tx) {
	rand.Read(t[:])
	return t
}

func probeKey(private *ecdh.PrivateKey, public Key) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(public[:])
	if err != nil {
		return nil, err
	}
	shared, err := private.ECDH(p) // fails for keys that give a predictable result
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, shared)
	m.Write([]byte("knotwire probe v1"))
	return m.Sum(nil), nil
}

func sealProbe(key []byte, kind byte, from Key, t tx) []byte {
	b := make([]byte, 0, probeLen)
	b = append(b, magic...)
	b = append(b, kind)
	b = append(b, from[:]...)
	b = append(b, t[:]...)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(b)
}

func isProbe(b []byte) bool { return len(b) == probeLen && string(b[:len(magic)]) == magic }

// openProbe checks a probe; keyOf returns nil for unknown senders.
func openProbe(b []byte, keyOf func(Key) []byte) (kind byte, from Key, t tx, err error) {
	kind = b[len(magic)]
	copy(from[:], b[len(magic)+1:])
	copy(t[:], b[len(magic)+33:])
	key := keyOf(from)
	if key == nil {
		return kind, from, t, errors.New("unknown sender")
	}
	m := hmac.New(sha256.New, key)
	m.Write(b[:probeLen-sha256.Size])
	if !hmac.Equal(m.Sum(nil), b[probeLen-sha256.Size:]) || !slices.Contains([]byte{kindPing, kindPong}, kind) {
		return kind, from, t, errors.New("invalid probe")
	}
	return kind, from, t, nil
}
