// Package names lets the system find devices by name, through a block in the hosts file.
package names

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	// Path is the system's hosts file.
	Path = "/etc/hosts"
	// Domain is under .internal, which is reserved for private networks.
	Domain = "knotwire.internal"

	begin = "# BEGIN Knotwire (changes in this block are overwritten)"
	end   = "# END Knotwire"

	maxFile = 4 << 20
)

var valid = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Update makes the block in the file match devices, or removes it if there are none. Names in
// skip get only their full form, as do names that the rest of the file already defines.
func Update(path string, devices map[string]netip.Addr, skip ...string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxFile {
		return fmt.Errorf("%s is too large", path)
	}
	old := string(b)
	text, err := edit(old, devices, skip)
	if err != nil || text == old {
		return err
	}
	// Written in place: replacing the file would lose its owner and labels, and fails where
	// it is a mount, as in containers.
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return err
	}
	return errors.Join(f.Truncate(int64(len(text))), f.Sync())
}

func edit(text string, devices map[string]netip.Addr, skip []string) (string, error) {
	rest, err := without(text)
	if err != nil {
		return "", err
	}
	taken := map[string]bool{"localhost": true, "broadcasthost": true}
	for _, s := range skip {
		taken[strings.ToLower(s)] = true
	}
	for line := range strings.Lines(rest) {
		line, _, _ = strings.Cut(line, "#")
		if fields := strings.Fields(line); len(fields) > 1 {
			for _, n := range fields[1:] {
				taken[strings.ToLower(n)] = true
			}
		}
	}
	var block strings.Builder
	for _, name := range slices.Sorted(maps.Keys(devices)) {
		full := name + "." + Domain
		if !valid.MatchString(name) || !devices[name].IsValid() || taken[full] {
			continue
		}
		fmt.Fprintf(&block, "%s\t%s", devices[name], full)
		if !taken[name] {
			fmt.Fprintf(&block, " %s", name)
		}
		block.WriteString("\n")
	}
	if block.Len() == 0 {
		return rest, nil
	}
	if rest != "" && !strings.HasSuffix(rest, "\n") {
		// The line break belongs to the block, so removing it restores the file exactly.
		return rest + "\n" + begin + " +\n" + block.String() + end + "\n", nil
	}
	return rest + begin + "\n" + block.String() + end + "\n", nil
}

// without returns the text without the block. It refuses a damaged block instead of guessing
// which lines belong to it.
func without(text string) (string, error) {
	var out strings.Builder
	inside, blocks := false, 0
	for line := range strings.Lines(text) {
		switch l := strings.TrimRight(line, "\r\n"); {
		case l == begin || l == begin+" +":
			if inside || blocks > 0 {
				return "", errDamaged
			}
			inside = true
			blocks++
			if l != begin {
				s := strings.TrimSuffix(out.String(), "\n")
				out.Reset()
				out.WriteString(s)
			}
		case l == end:
			if !inside {
				return "", errDamaged
			}
			inside = false
		case !inside:
			out.WriteString(line)
		}
	}
	if inside {
		return "", errDamaged
	}
	return out.String(), nil
}

var errDamaged = errors.New("the Knotwire block in the hosts file is damaged; remove it by hand")
