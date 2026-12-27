package names

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestUpdateRestoresTheFileExactly(t *testing.T) {
	for _, original := range []string{"", "127.0.0.1 localhost\n", "127.0.0.1\tlocalhost", "a\r\n\r\n# x\n\n\n", "127.0.0.1 localhost\n\n"} {
		p := filepath.Join(t.TempDir(), "hosts")
		if err := os.WriteFile(p, []byte(original), 0o640); err != nil {
			t.Fatal(err)
		}
		read := func() string { b, _ := os.ReadFile(p); return string(b) }
		for _, d := range []map[string]netip.Addr{
			{"mini": addr("10.77.0.6"), "nas": addr("10.77.0.7")},
			{"mini": addr("10.77.0.8")},
		} {
			for range 2 {
				if err := Update(p, d); err != nil {
					t.Fatal(err)
				}
			}
			got := read()
			if !strings.HasPrefix(got, original) || strings.Count(got, begin) != 1 || strings.Contains(got, "nas") != (len(d) == 2) {
				t.Errorf("%q became %q", original, got)
			}
			if want := d["mini"].String() + "\tmini.knotwire.internal mini\n"; !strings.Contains(got, want) {
				t.Errorf("missing %q in %q", want, got)
			}
		}
		if err := Update(p, nil); err != nil {
			t.Fatal(err)
		}
		if got := read(); got != original {
			t.Errorf("%q was restored as %q", original, got)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
}

func TestNamesThatAreTaken(t *testing.T) {
	text := "127.0.0.1 localhost\n10.0.0.1 Wiki other # nas\n10.0.0.2 full.knotwire.internal\n"
	a := addr("10.77.0.9")
	got, err := edit(text, map[string]netip.Addr{"wiki": a, "localhost": a, "nas": a, "me": a, "full": a}, []string{"Me"})
	if err != nil {
		t.Fatal(err)
	}
	want := text + begin + "\n" +
		"10.77.0.9\tlocalhost.knotwire.internal\n" +
		"10.77.0.9\tme.knotwire.internal\n" +
		"10.77.0.9\tnas.knotwire.internal nas\n" +
		"10.77.0.9\twiki.knotwire.internal\n" + end + "\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestHostileNames(t *testing.T) {
	bad := map[string]netip.Addr{}
	for _, n := range []string{"", "a b", "a\n1.2.3.4 bank.com", "bank.com", "a#", "a\t", "-a", "A", "é", strings.Repeat("a", 64), "x\n"} {
		bad[n] = addr("10.77.0.9")
	}
	bad["noaddress"] = netip.Addr{}
	if got, err := edit("x\n", bad, nil); err != nil || got != "x\n" {
		t.Errorf("%q, %v", got, err)
	}
}

func TestDamagedBlockIsLeftAlone(t *testing.T) {
	for _, text := range []string{
		begin + "\n1.1.1.1 mine\n", end + "\n",
		begin + "\n" + begin + "\n" + end + "\n",
		begin + "\n" + end + "\n" + begin + "\n" + end + "\n",
	} {
		p := filepath.Join(t.TempDir(), "hosts")
		os.WriteFile(p, []byte(text), 0o644)
		if err := Update(p, map[string]netip.Addr{"a": addr("10.77.0.9")}); err == nil {
			t.Errorf("accepted %q", text)
		}
		if b, _ := os.ReadFile(p); string(b) != text {
			t.Errorf("%q became %q", text, b)
		}
	}
}
