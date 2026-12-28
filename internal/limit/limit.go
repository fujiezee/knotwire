// Package limit slows down those who keep using wrong passwords.
package limit

import (
	"sync"
	"time"
)

const (
	maxFailures = 10
	failureSpan = 15 * time.Minute
	maxClients  = 10000
)

// Limiter counts the wrong attempts of each client. K tells the clients apart.
type Limiter[K comparable] struct {
	mu    sync.Mutex
	fails map[K]*failures
	now   func() time.Time
}

func New[K comparable](now func() time.Time) *Limiter[K] {
	return &Limiter[K]{fails: map[K]*failures{}, now: now}
}

type failures struct {
	n    int
	ends time.Time
}

// Begin counts an attempt before its result is known, so attempts at the same time count too.
// It reports false if the client has to wait.
func (l *Limiter[K]) Begin(c K) bool {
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

// Passed takes back an attempt that did not fail because of a wrong password.
func (l *Limiter[K]) Passed(c K) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.fails[c]; f != nil && f.n > 0 {
		f.n--
	}
}
