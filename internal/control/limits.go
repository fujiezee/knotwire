package control

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	// ErrSuspended means that the owner of the server has closed the account for now.
	ErrSuspended = errors.New("this account is suspended")
	ErrDevices   = errors.New("this account has reached its number of devices")
)

const (
	gigabyte  = 1_000_000_000
	maxLimit  = 1_000_000
	saveUsage = 10 * time.Second
)

// Limits of an account. Zero means no limit.
type Limits struct {
	Devices int `json:"devices,omitempty"`
	RelayGB int `json:"relay_gb,omitempty"` // relayed traffic in a calendar month
}

func (l Limits) validate() error {
	if l.Devices < 0 || l.RelayGB < 0 || l.Devices > maxLimit || l.RelayGB > maxLimit {
		return errors.New("a limit is a number up to 1000000, or 0 for no limit")
	}
	return nil
}

func (s *Store) SetLimits(l Limits) error {
	if err := l.validate(); err != nil {
		return err
	}
	return s.update(func(st *state) error { st.Limits = l; return nil })
}

// Suspend stops all access to the account until it is resumed. Nothing is deleted.
func (s *Store) Suspend(on bool) error {
	return s.update(func(st *state) error { st.Suspended = on; return nil })
}

func (s *Store) Limits() (l Limits, suspended bool, err error) {
	err = s.view(func(st *state) error { l, suspended = st.Limits, st.Suspended; return nil })
	return l, suspended, err
}

// Relayed returns the bytes relayed for the account this month, as last saved by the server.
func (s *Store) Relayed() (int64, error) {
	u, err := readUsage(s.dir)
	if err != nil || u.Month != month(s.now()) {
		return 0, err
	}
	return u.Bytes, nil
}

type usage struct {
	Month string `json:"month"`
	Bytes int64  `json:"bytes"`
}

func usagePath(dir string) string { return filepath.Join(dir, "usage.json") }

func readUsage(dir string) (u usage, err error) {
	b, err := os.ReadFile(usagePath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &u)
	}
	return u, err
}

func month(t time.Time) string { return t.Format("2006-01") }

// meter counts what the relay sends for one account.
type meter struct {
	dir string
	now func() time.Time

	mu     sync.Mutex
	limit  int64 // bytes, 0 for none
	used   usage
	ends   time.Time // when the month in used is over
	saving bool

	file    sync.Mutex // held while writing
	stopped bool
}

func newMeter(dir string) (*meter, error) {
	u, err := readUsage(dir)
	return &meter{dir: dir, now: time.Now, used: u}, err
}

// turn starts a new count when the month changes. The caller holds mu.
func (m *meter) turn() {
	now := m.now()
	if now.Before(m.ends) {
		return
	}
	m.ends = time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, now.Location())
	if this := month(now); m.used.Month != this {
		m.used = usage{Month: this}
	}
}

func (m *meter) setLimit(bytes int64) {
	m.mu.Lock()
	m.limit = bytes
	m.mu.Unlock()
}

func (m *meter) bytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.turn()
	return m.used.Bytes
}

// Over reports whether the account has used up its traffic.
func (m *meter) Over() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.turn()
	return m.limit > 0 && m.used.Bytes >= m.limit
}

func (m *meter) Add(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.turn()
	m.used.Bytes += int64(n)
	if !m.saving {
		m.saving = true
		time.AfterFunc(saveUsage, m.save)
	}
}

func (m *meter) save() {
	m.file.Lock()
	defer m.file.Unlock()
	if !m.stopped {
		m.write()
	}
}

// stop saves the count one last time.
func (m *meter) stop() {
	m.file.Lock()
	defer m.file.Unlock()
	m.mu.Lock()
	unsaved := m.saving
	m.mu.Unlock()
	if unsaved && !m.stopped {
		m.write()
	}
	m.stopped = true
}

func (m *meter) write() {
	m.mu.Lock()
	m.saving = false
	b, err := json.Marshal(m.used)
	m.mu.Unlock()
	if err == nil {
		err = WriteFile(usagePath(m.dir), b)
	}
	if err != nil {
		log.Printf("cannot save the relayed traffic: %v", err)
	}
}
