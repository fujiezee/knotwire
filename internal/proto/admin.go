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

// AdminRegister creates an account with an invitation.
type AdminRegister struct {
	Invite   string `json:"invite"`
	Account  string `json:"account"`
	Password string `json:"password"`
}

type AdminPassword struct {
	Current  string `json:"current"`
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

	Owner      bool  `json:"owner"`       // may manage other accounts here
	MaxDevices int   `json:"max_devices"` // 0 means no limit
	RelayGB    int   `json:"relay_gb"`
	Relayed    int64 `json:"relayed"` // bytes this month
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

// OwnerState lists all accounts of a server, without anything from inside their networks.
type OwnerState struct {
	Accounts []OwnerAccount `json:"accounts"`
	Invites  []OwnerInvite  `json:"invites"`
}

type OwnerAccount struct {
	Name       string     `json:"name"`
	Created    *time.Time `json:"created"`
	Devices    int        `json:"devices"`
	Online     int        `json:"online"`
	MaxDevices int        `json:"max_devices"`
	Relayed    int64      `json:"relayed"`
	RelayGB    int        `json:"relay_gb"`
	Suspended  bool       `json:"suspended"`
	Damaged    bool       `json:"damaged"` // its file cannot be read
}

type OwnerInvite struct {
	ID      string    `json:"id"`
	Note    string    `json:"note"`
	Devices int       `json:"devices"`
	RelayGB int       `json:"relay_gb"`
	Expires time.Time `json:"expires"`
	Expired bool      `json:"expired"`
	Account string    `json:"account"` // who used it
}

// OwnerChange holds the arguments of all of the owner's actions.
type OwnerChange struct {
	Account string `json:"account"`
	Invite  string `json:"invite"`
	Note    string `json:"note"`
	Devices int    `json:"devices"`
	RelayGB int    `json:"relay_gb"`
	On      bool   `json:"on"`
}

type OwnerInvited struct {
	Secret string `json:"secret"`
	Days   int    `json:"days"`
}

type OwnerPassword struct {
	Password string `json:"password"`
}
