package service

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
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

// prepareLog creates the log for a service that does not run as root. launchd opens it as that user, who
// cannot create files in /var/log, and then does not start the program.
func (s Service) prepareLog(name string) error {
	if name == "" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	f, err := os.OpenFile(s.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	return errors.Join(f.Chown(uid, gid), f.Close())
}

func (s Service) start() error {
	if err := command("launchctl", "enable", "system/"+s.name); err != nil {
		return err
	}
	return command("launchctl", "bootstrap", "system", s.definition)
}

func (s Service) cleanup() error { return nil }
