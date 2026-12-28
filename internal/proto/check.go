package proto

import "net/netip"

const (
	PathCheck = "/v1/check"
	// MaxProbes limits how many targets a gateway tries for others at a time.
	MaxProbes = 8
)

// RouteLimit names the only devices that may use a network behind the receiver.
type RouteLimit struct {
	Network netip.Prefix `json:"network"`
	From    []netip.Addr `json:"from"`
}

// Probe asks a gateway to open a TCP connection to a machine on a network it forwards to.
type Probe struct {
	ID string         `json:"id"`
	To netip.AddrPort `json:"to"`
}

type ProbeResult struct {
	ID        string     `json:"id"`
	Error     string     `json:"error,omitempty"` // empty if it connected
	Interface string     `json:"interface,omitempty"`
	Source    netip.Addr `json:"source,omitzero"`
	Millis    int64      `json:"millis"`
}

// CheckRequest asks whether the sender may open a TCP connection.
type CheckRequest struct {
	To netip.AddrPort `json:"to"`
}

// CheckStep is one condition for a connection.
type CheckStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type CheckResponse struct {
	// Steps end with the first that fails.
	Steps []CheckStep `json:"steps"`
	// Gateway and Network are set if the target is behind a device.
	Gateway string       `json:"gateway,omitempty"`
	Network netip.Prefix `json:"network,omitzero"`
	// Probe is missing if the gateway did not report in time.
	Probe *ProbeResult `json:"probe,omitempty"`
}
