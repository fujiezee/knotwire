package main

import (
	"net/netip"
	"testing"

	"github.com/fujiezee/knotwire/internal/control"
)

func TestHasPassword(t *testing.T) {
	dir := t.TempDir()
	if hasPassword(dir) {
		t.Error("without a network")
	}
	s, err := control.Init(dir, netip.MustParsePrefix(defaultNetwork))
	if err != nil {
		t.Fatal(err)
	}
	if hasPassword(dir) {
		t.Error("before the first password")
	}
	if _, err := s.NewAdminPassword(); err != nil {
		t.Fatal(err)
	}
	if !hasPassword(dir) {
		t.Error("after the first password")
	}
}
