package service

import (
	"errors"
	"os"
	"path/filepath"
)

var (
	Client = Service{
		name:       "knotwire",
		about:      "Knotwire client",
		program:    "/usr/local/lib/knotwire/knotwire",
		definition: "/etc/systemd/system/knotwire.service",
	}
	Server = Service{
		name:       "knotwire-server",
		about:      "Knotwire server",
		program:    "/usr/local/lib/knotwire/knotwire-server",
		definition: "/etc/systemd/system/knotwire-server.service",
		lowPorts:   true,
	}
)

// LogHint tells people where to look when the service does not work.
func (s Service) LogHint() string { return "run journalctl -u " + s.name }

func (s Service) render(user string, args []string) string { return s.systemdUnit(user, args) }

func (s Service) stop() error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this system does not use systemd")
	}
	if !s.Installed() {
		return nil
	}
	return command("systemctl", "disable", "--now", s.name)
}

// prepareLog does nothing, because the journal keeps the log.
func (s Service) prepareLog(string) error { return nil }

func (s Service) start() error {
	if err := command("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return command("systemctl", "enable", "--now", s.name)
}

func (s Service) cleanup() error {
	os.Remove(filepath.Dir(s.program)) // only succeeds when empty
	return command("systemctl", "daemon-reload")
}
