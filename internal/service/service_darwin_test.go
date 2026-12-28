package service

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestPrepareLogKeepsWhatIsThere(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	s := Service{log: filepath.Join(t.TempDir(), "log")}
	if err := s.prepareLog(me.Username); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.log, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.prepareLog(me.Username); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(s.log); err != nil || string(b) != "old" {
		t.Fatalf("%q %v", b, err)
	}
}
