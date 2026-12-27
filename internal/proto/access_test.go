package proto

import "testing"

func TestPorts(t *testing.T) {
	for _, s := range []string{"all", "tcp/22", "tcp/22,udp/5000-5010,tcp/65535"} {
		p, err := ParsePorts(s)
		if err != nil || FormatPorts(p) != s {
			t.Errorf("%s: %v %v", s, p, err)
		}
	}
	for _, s := range []string{"", "22", "tcp", "tcp/", "tcp/0", "tcp/65536", "tcp/9-1", "icmp/1", "tcp/22,", "tcp/22, udp/1", "all,tcp/1", "tcp/1-2-3"} {
		if p, err := ParsePorts(s); err == nil {
			t.Errorf("%q accepted as %v", s, p)
		}
	}
}
