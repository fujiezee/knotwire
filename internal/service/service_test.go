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
	p := Service{name: "l", program: "/p", log: "/log"}.launchdPlist("me", []string{"up", "--state", "/Users/a & <b>/device.json"})
	if !strings.Contains(p, "<string>/Users/a &amp; &lt;b&gt;/device.json</string>") || !strings.Contains(p, "<key>UserName</key>\n\t<string>me</string>") {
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
	u := Service{program: "/p"}.systemdUnit("", []string{"up", "--state", `/home/a b/$x%n"\/device.json`})
	if want := `ExecStart=/p "up" "--state" "/home/a b/$$x%%n\"\\/device.json"` + "\n"; !strings.Contains(u, want) {
		t.Fatalf("missing %s in\n%s", want, u)
	}
	if strings.Contains(u, "User=") {
		t.Fatal("the client needs root")
	}
	if u := (Service{program: "/p", lowPorts: true}).systemdUnit("kw", nil); !strings.Contains(u, "User=kw\n") || !strings.Contains(u, "AmbientCapabilities=CAP_NET_BIND_SERVICE") {
		t.Fatal(u)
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
