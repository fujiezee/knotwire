package proto

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Ports is a range of TCP or UDP ports.
type Ports struct {
	Protocol string `json:"protocol"` // "tcp" or "udp"
	First    uint16 `json:"first"`
	Last     uint16 `json:"last"`
}

// Grant lets one device reach the receiver of the message, or a network behind the receiver
// if To is set. No ports means all traffic.
type Grant struct {
	From  netip.Addr   `json:"from"`
	To    netip.Prefix `json:"to,omitzero"`
	Ports []Ports      `json:"ports,omitempty"`
}

// Access tells a device what it may accept from others. When Restricted is false it accepts
// everything from its peers.
type Access struct {
	Restricted bool    `json:"restricted"`
	Grants     []Grant `json:"grants,omitempty"`
}

// ParsePorts reads "all" (returned as nil) or a list such as "tcp/22,udp/5000-5010".
func ParsePorts(s string) ([]Ports, error) {
	if s == "all" {
		return nil, nil
	}
	var out []Ports
	for _, part := range strings.Split(s, ",") {
		protocol, ports, _ := strings.Cut(part, "/")
		first, last, isRange := strings.Cut(ports, "-")
		if !isRange {
			last = first
		}
		a, err1 := strconv.ParseUint(first, 10, 16)
		b, err2 := strconv.ParseUint(last, 10, 16)
		if protocol != "tcp" && protocol != "udp" || err1 != nil || err2 != nil || a == 0 || a > b {
			return nil, fmt.Errorf("invalid ports %q; use all, or a list such as tcp/22,udp/5000-5010", part)
		}
		out = append(out, Ports{protocol, uint16(a), uint16(b)})
	}
	return out, nil
}

// FormatPorts is the opposite of ParsePorts.
func FormatPorts(list []Ports) string {
	if len(list) == 0 {
		return "all"
	}
	var out []string
	for _, p := range list {
		s := fmt.Sprintf("%s/%d", p.Protocol, p.First)
		if p.Last != p.First {
			s += fmt.Sprintf("-%d", p.Last)
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}
