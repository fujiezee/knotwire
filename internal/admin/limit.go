package admin

import (
	"net/netip"
	"sync"
	"time"
)

const (
	maxFailures = 10
	failureSpan = 15 * time.Minute
	maxClients  = 10000
)

// limiter slows down clients that keep using wrong passwords.
type limiter struct {
	mu    sync.Mutex
	fails map[netip.Prefix]*failures
	now   func() time.Time
}

type failures struct {
	n    int
	ends time.Time
}

// client is an IPv4 address, or an IPv6 network, because one client has many addresses in it.
func client(remote string) netip.Prefix {
	a, _ := netip.ParseAddrPort(remote)
	ip := a.Addr().Unmap().WithZone("")
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits)
	return p
}

func (l *limiter) blocked(c netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fails[c]
	return f != nil && f.n >= maxFailures && l.now().Before(f.ends)
}

func (l *limiter) failed(c netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, f := range l.fails {
		if !now.Before(f.ends) {
			delete(l.fails, k)
		}
	}
	f := l.fails[c]
	if f == nil {
		if len(l.fails) >= maxClients {
			return // the passwords are random; the limit only keeps the noise down
		}
		f = &failures{}
		l.fails[c] = f
	}
	f.n++
	f.ends = now.Add(failureSpan)
}
