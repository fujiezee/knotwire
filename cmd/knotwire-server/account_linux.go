package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	systemData = "/var/lib/knotwire-server"
	systemUser = "knotwire"
)

// defaultData is the installed server's folder, or the one in the home folder.
func defaultData(home string) string {
	if _, err := os.Stat(systemData); err == nil {
		return systemData
	}
	return filepath.Join(home, ".knotwire-server")
}

// serverAccount creates a system user without a login, and its folder.
func serverAccount() (a account, err error) {
	u, err := user.Lookup(systemUser)
	if err != nil {
		out, err := exec.Command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", systemData, "--shell", "/usr/sbin/nologin", systemUser).CombinedOutput()
		if err != nil {
			return a, fmt.Errorf("creating the user %s: %w: %s", systemUser, err, strings.TrimSpace(string(out)))
		}
		if u, err = user.Lookup(systemUser); err != nil {
			return a, err
		}
	}
	if _, err := os.Stat(systemData); errors.Is(err, os.ErrNotExist) {
		homes := []string{os.Getenv("HOME")}
		if u, err := user.Lookup(os.Getenv("SUDO_USER")); err == nil {
			homes = append(homes, u.HomeDir)
		}
		for _, h := range homes {
			old := filepath.Join(h, ".knotwire-server")
			if _, err := os.Stat(filepath.Join(old, "network.json")); err == nil {
				return a, fmt.Errorf("there is already a network in %[1]s. To keep it, stop its server and run this, then install again:\n\n  sudo mv %[1]s %[2]s && sudo chown -R %[3]s: %[2]s\n\nOr rename the folder to start with a new network", old, systemData, systemUser)
			}
		}
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil {
		return a, err
	}
	if err := os.Mkdir(systemData, 0o700); err == nil {
		err = os.Chown(systemData, int(uid), int(gid))
		if err != nil {
			return a, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return a, err
	}
	return account{systemUser, uint32(uid), uint32(gid), systemData}, nil
}
