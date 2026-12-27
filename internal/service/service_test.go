package service

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaunchdPlistEscapesPaths(t *testing.T) {
	p := launchdPlist("l", "/p", "/Users/a & <b>/device.json", "/log")
	if !strings.Contains(p, "<string>/Users/a &amp; &lt;b&gt;/device.json</string>") {
		t.Fatal(p)
	}
	d := xml.NewDecoder(strings.NewReader(p))
	for {
		if _, err := d.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemdUnitQuotesPaths(t *testing.T) {
	u := systemdUnit("/p", `/home/a b/$x%n"\/device.json`)
	if want := `ExecStart=/p up --state "/home/a b/$$x%%n\"\\/device.json"` + "\n"; !strings.Contains(u, want) {
		t.Fatalf("missing %s in\n%s", want, u)
	}
}

func TestWriteFileReplacesAndSetsMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	for _, s := range []string{"old, longer", "new"} {
		if err := writeFile(p, strings.NewReader(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	if string(b) != "new" || fi.Mode().Perm() != 0o755 {
		t.Fatalf("%q %v", b, fi.Mode())
	}
}
