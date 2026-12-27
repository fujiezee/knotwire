package service

import (
	"errors"
	"os/exec"
	"time"
)

const (
	label      = "io.github.fujiezee.knotwire"
	program    = "/Library/PrivilegedHelperTools/knotwire"
	definition = "/Library/LaunchDaemons/" + label + ".plist"
	logFile    = "/var/log/knotwire.log"

	// LogHint tells people where to look when the service does not connect.
	LogHint = "see " + logFile
)

func render(state string) string { return launchdPlist(label, program, state, logFile) }

func loaded() bool { return exec.Command("launchctl", "print", "system/"+label).Run() == nil }

func stop() error {
	if !loaded() {
		return nil
	}
	if err := command("launchctl", "bootout", "system/"+label); err != nil && loaded() {
		return err
	}
	// bootout can return before the old process has gone.
	for range 50 {
		if !loaded() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the old service did not stop")
}

func start() error {
	if err := command("launchctl", "enable", "system/"+label); err != nil {
		return err
	}
	return command("launchctl", "bootstrap", "system", definition)
}

func cleanup() error { return nil }
