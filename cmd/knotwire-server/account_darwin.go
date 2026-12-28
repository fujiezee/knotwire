package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

func defaultData(home string) string { return filepath.Join(home, ".knotwire-server") }

// serverAccount is the person who runs sudo, so the commands need no sudo afterwards.
func serverAccount() (a account, err error) {
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return a, errors.New("run install with sudo from your own account")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return a, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	return account{name, uint32(uid), uint32(gid), defaultData(u.HomeDir)}, errors.Join(err1, err2)
}
