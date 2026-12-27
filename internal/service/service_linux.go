package service

import (
	"errors"
	"os"
	"path/filepath"
)

const (
	unit       = "knotwire.service"
	program    = "/usr/local/lib/knotwire/knotwire"
	definition = "/etc/systemd/system/" + unit

	// LogHint tells people where to look when the service does not connect.
	LogHint = "run journalctl -u knotwire"
)

func render(state string) string { return systemdUnit(program, state) }

func stop() error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this system does not use systemd")
	}
	if !Installed() {
		return nil
	}
	return command("systemctl", "disable", "--now", unit)
}

func start() error {
	if err := command("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return command("systemctl", "enable", "--now", unit)
}

func cleanup() error {
	os.Remove(filepath.Dir(program)) // only succeeds when empty
	return command("systemctl", "daemon-reload")
}
