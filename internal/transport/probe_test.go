package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestProbeAuthentication(t *testing.T) {
	newKey := func() (*ecdh.PrivateKey, Key) {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		return k, Key(k.PublicKey().Bytes())
	}
	a, pubA := newKey()
	b, pubB := newKey()
	keyA, errA := probeKey(a, pubB)
	keyB, errB := probeKey(b, pubA)
	if errA != nil || errB != nil || string(keyA) != string(keyB) {
		t.Fatal("the two sides derive different keys")
	}
	if _, err := probeKey(a, Key{}); err == nil {
		t.Fatal("an all-zero public key was accepted")
	}
	// b knows a, and nobody else.
	keyOf := func(k Key) []byte {
		if k == pubA {
			return keyB
		}
		return nil
	}
	id := newTx()
	good := sealProbe(keyA, kindPing, pubA, id)
	if kind, from, got, err := openProbe(good, keyOf); err != nil || kind != kindPing || from != pubA || got != id {
		t.Fatalf("valid probe refused: %v", err)
	}
	for i := len(magic); i < probeLen; i++ {
		bad := append([]byte(nil), good...)
		bad[i] ^= 1
		if _, _, _, err := openProbe(bad, keyOf); err == nil {
			t.Fatalf("change in byte %d not noticed", i)
		}
	}
	// A probe sent back to its author must not pass as one from the peer.
	if _, _, _, err := openProbe(good, func(k Key) []byte {
		if k == pubB {
			return keyA
		}
		return nil
	}); err == nil {
		t.Fatal("reflected probe accepted")
	}
	if isProbe(good[:probeLen-1]) || isProbe(append(good, 0)) {
		t.Fatal("wrong length accepted")
	}
}
