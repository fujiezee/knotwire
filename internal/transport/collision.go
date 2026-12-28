package transport

import (
	"bytes"
	"time"
)

// Two devices that start a WireGuard handshake at the same time cancel each other's: each answers
// the other and forgets its own. Both try again 5 seconds later, almost at the same time, so with
// a slow relay this can repeat for a long time. Therefore the device with the larger key holds the
// other's handshake back for a moment while it waits for the answer to its own.

const holdFor = 1500 * time.Millisecond

func isInitiation(b []byte) bool { return len(b) == 148 && b[0] == 1 }
func isResponse(b []byte) bool   { return len(b) == 92 && b[0] == 2 }

// started notes that this device sends a handshake to k.
func (t *Transport) started(k Key) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p := t.peers[k]; p != nil {
		p.initiated = time.Now()
	}
}

// fromRelay passes on a packet, except for a handshake that has to wait.
func (t *Transport) fromRelay(from Key, data []byte) {
	if isInitiation(data) && t.hold(from, data) {
		return
	}
	if isResponse(data) {
		t.mu.Lock()
		if p := t.peers[from]; p != nil {
			p.initiated, p.held = time.Time{}, nil
		}
		t.mu.Unlock()
	}
	t.deliver(from, data)
}

func (t *Transport) hold(from Key, data []byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[from]
	if p == nil || bytes.Compare(t.self[:], from[:]) < 0 {
		return false
	}
	wait := holdFor - time.Since(p.initiated)
	if wait <= 0 {
		return false
	}
	p.held = data
	time.AfterFunc(wait, func() {
		t.mu.Lock()
		still := len(p.held) > 0 && &p.held[0] == &data[0]
		if still {
			p.held = nil
		}
		t.mu.Unlock()
		if still { // ours was lost, or the answer takes too long
			t.deliver(from, data)
		}
	})
	return true
}

func (t *Transport) deliver(from Key, data []byte) {
	select {
	case t.relayed <- relayPacket{from, data}:
	default:
	}
}
