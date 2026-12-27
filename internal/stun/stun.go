// Package stun implements the two STUN messages (RFC 8489) needed to learn a public address.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
)

const (
	cookie     = 0x2112A442
	headerLen  = 20
	bindingReq = 0x0001
	bindingOK  = 0x0101
	attrXorMap = 0x0020
)

type TxID [12]byte

func header(kind uint16, bodyLen int, id TxID) []byte {
	b := make([]byte, headerLen, headerLen+bodyLen)
	binary.BigEndian.PutUint16(b, kind)
	binary.BigEndian.PutUint16(b[2:], uint16(bodyLen))
	binary.BigEndian.PutUint32(b[4:], cookie)
	copy(b[8:], id[:])
	return b
}

// Request returns a new binding request and its transaction ID.
func Request() ([]byte, TxID) {
	var id TxID
	rand.Read(id[:])
	return header(bindingReq, 0, id), id
}

func parse(b []byte, kind uint16) (id TxID, body []byte, ok bool) {
	if !Is(b) || binary.BigEndian.Uint16(b) != kind || int(binary.BigEndian.Uint16(b[2:])) != len(b)-headerLen {
		return id, nil, false
	}
	copy(id[:], b[8:])
	return id, b[headerLen:], true
}

// Is reports whether b looks like STUN rather than WireGuard.
func Is(b []byte) bool {
	if len(b) < headerLen || binary.BigEndian.Uint32(b[4:]) != cookie {
		return false
	}
	// WireGuard messages start with 1..4, 0, 0, 0, which matches neither type.
	kind := binary.BigEndian.Uint16(b)
	return kind == bindingReq || kind == bindingOK
}

// xor hides or reveals an address; the operation is its own inverse.
func xor(ip []byte, id TxID) {
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], cookie)
	copy(key[4:], id[:])
	for i := range ip {
		ip[i] ^= key[i]
	}
}

func response(id TxID, from netip.AddrPort) []byte {
	ip, family := from.Addr().Unmap().AsSlice(), byte(1)
	if len(ip) == 16 {
		family = 2
	}
	xor(ip, id)
	b := header(bindingOK, 8+len(ip), id)
	b = binary.BigEndian.AppendUint16(b, attrXorMap)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(ip)))
	b = append(b, 0, family)
	b = binary.BigEndian.AppendUint16(b, from.Port()^(cookie>>16))
	return append(b, ip...)
}

// ParseResponse returns the public address from a binding response.
func ParseResponse(b []byte) (TxID, netip.AddrPort, bool) {
	id, body, ok := parse(b, bindingOK)
	for ok && len(body) >= 4 {
		kind, n := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		body = body[4:]
		if n > len(body) {
			break
		}
		if kind == attrXorMap && (n == 8 && body[1] == 1 || n == 20 && body[1] == 2) {
			ip := append([]byte(nil), body[4:n]...)
			xor(ip, id)
			a, _ := netip.AddrFromSlice(ip)
			return id, netip.AddrPortFrom(a, binary.BigEndian.Uint16(body[2:])^(cookie>>16)), true
		}
		body = body[min(len(body), (n+3)&^3):]
	}
	return id, netip.AddrPort{}, false
}

// Serve answers binding requests until c is closed.
func Serve(c *net.UDPConn) error {
	b := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return err
		}
		if id, _, ok := parse(b[:n], bindingReq); ok {
			c.WriteToUDPAddrPort(response(id, from), from)
		}
	}
}
