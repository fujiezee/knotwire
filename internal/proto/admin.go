package proto

import (
	"net/netip"
	"time"
)

const (
	// PathAdmin is followed by the name of an action.
	PathAdmin = "/v1/admin/"
	// PathWeb is the same for a public page on another machine, which has a web key.
	PathWeb = "/v1/web/"
	// HeaderSession carries the session that a sign-in returned.
	HeaderSession = "Knotwire-Session"
)

type AdminSignIn struct {
	// Account is only used on the server's own page. Elsewhere the device decides.
	Account  string `json:"account,omitempty"`
	Password string `json:"password"`
}

type AdminSession struct {
	Session string `json:"session"`
}

// AdminState is all that the admin page shows. It holds no secrets, not even hashed ones.
type AdminState struct {
	Account    string        `json:"account"`
	Self       string        `json:"self"` // the device that asks
	Restricted bool          `json:"restricted"`
	Devices    []AdminDevice `json:"devices"`
	Routes     []AdminRoute  `json:"routes"`
	Rules      []AdminRule   `json:"rules"`
}

type AdminDevice struct {
	Name     string     `json:"name"`
	Address  netip.Addr `json:"address"`
	Online   bool       `json:"online"`
	LastSeen time.Time  `json:"last_seen"`
	Expired  bool       `json:"expired"`
	Ends     *time.Time `json:"ends"` // nil means no end date
	Outdated bool       `json:"outdated"`
}

type AdminRoute struct {
	Device   string       `json:"device"`
	Network  netip.Prefix `json:"network"`
	Offered  bool         `json:"offered"`
	Approved bool         `json:"approved"`
	Limited  bool         `json:"limited"`
	Users    []string     `json:"users"`
	Outdated bool         `json:"outdated"`
}

type AdminRule struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Ports string `json:"ports"`
}

// AdminChange holds the arguments of all actions. Each uses those it needs.
type AdminChange struct {
	Device  string         `json:"device"`
	Days    int            `json:"days"` // 0 follows the network's policy
	Never   bool           `json:"never"`
	Network netip.Prefix   `json:"network"`
	Approve bool           `json:"approve"`
	Limited bool           `json:"limited"`
	Users   []string       `json:"users"`
	Rule    AdminRule      `json:"rule"`
	Index   int            `json:"index"`
	On      bool           `json:"on"`
	To      netip.AddrPort `json:"to"`
}

type AdminKey struct {
	Secret  string `json:"secret"`
	Minutes int    `json:"minutes"`
}
