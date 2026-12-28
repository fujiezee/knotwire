package service

import (
	"errors"
	"os/exec"
	"time"
)

var (
	Client = Service{
		name:       "io.github.fujiezee.knotwire",
		program:    "/Library/PrivilegedHelperTools/knotwire",
		definition: "/Library/LaunchDaemons/io.github.fujiezee.knotwire.plist",
		log:        "/var/log/knotwire.log",
	}
	Server = Service{
		name:       "io.github.fujiezee.knotwire-server",
		program:    "/Library/PrivilegedHelperTools/knotwire-server",
		definition: "/Library/LaunchDaemons/io.github.fujiezee.knotwire-server.plist",
		log:        "/var/log/knotwire-server.log",
	}
)

// LogHint tells people where to look when the service does not work.
func (s Service) LogHint() string { return "see " + s.log }

func (s Service) render(user string, args []string) string { return s.launchdPlist(user, args) }

func (s Service) loaded() bool {
	return exec.Command("launchctl", "print", "system/"+s.name).Run() == nil
}

func (s Service) stop() error {
	if !s.loaded() {
		return nil
	}
	if err := command("launchctl", "bootout", "system/"+s.name); err != nil && s.loaded() {
		return err
	}
	// bootout can return before the old process has gone.
	for range 50 {
		if !s.loaded() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the old service did not stop")
}

func (s Service) start() error {
	if err := command("launchctl", "enable", "system/"+s.name); err != nil {
		return err
	}
	return command("launchctl", "bootstrap", "system", s.definition)
}

func (s Service) cleanup() error { return nil }
