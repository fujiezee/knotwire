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

// begin counts an attempt before its result is known, so attempts at the same time count too.
// It reports false if the client has to wait.
func (l *limiter) begin(c netip.Prefix) bool {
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
			for k := range l.fails { // any one
				delete(l.fails, k)
				break
			}
		}
		f = &failures{ends: now.Add(failureSpan)}
		l.fails[c] = f
	}
	if f.n >= maxFailures {
		return false
	}
	f.n++
	f.ends = now.Add(failureSpan)
	return true
}

// passed takes back an attempt that did not fail because of a wrong password.
func (l *limiter) passed(c netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.fails[c]; f != nil && f.n > 0 {
		f.n--
	}
}
