// Package service runs the client in the background and starts it at boot.
package service

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrNotInstalled means there is no service to remove.
var ErrNotInstalled = errors.New("the service is not installed")

// Installed reports whether the service definition exists.
func Installed() bool {
	_, err := os.Stat(definition)
	return err == nil
}

// Install copies the running program to a folder only root can change, then starts it at
// once and at every boot. It replaces an earlier installation.
func Install(state string) error {
	state, err := filepath.Abs(state)
	if err != nil {
		return err
	}
	if strings.ContainsAny(state, "\r\n") {
		return errors.New("the device file path contains a line break")
	}
	if err := copyProgram(); err != nil {
		return err
	}
	if err := stop(); err != nil {
		return err
	}
	if err := writeFile(definition, strings.NewReader(render(state)), 0o644); err != nil {
		return err
	}
	return start()
}

// Uninstall stops the service and removes what Install added. The device stays joined.
func Uninstall() error {
	if !Installed() {
		return ErrNotInstalled
	}
	if err := stop(); err != nil {
		return err
	}
	if err := os.Remove(definition); err != nil {
		return err
	}
	if err := os.Remove(program); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return cleanup()
}

func copyProgram() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if src, err = filepath.EvalSymlinks(src); err != nil {
		return err
	}
	if src == program {
		return nil
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		return err
	}
	return writeFile(program, f, 0o755)
}

// writeFile replaces path in one step, so a running program is never half overwritten.
func writeFile(path string, r io.Reader, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".knotwire-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, r)
	if err := errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func command(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func launchdPlist(label, program, state, log string) string {
	esc := func(s string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>up</string>
		<string>--state</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>%[4]s</string>
	<key>StandardErrorPath</key>
	<string>%[4]s</string>
</dict>
</plist>
`, esc(label), esc(program), esc(state), esc(log))
}

func systemdUnit(program, state string) string {
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
	}
	return fmt.Sprintf(`[Unit]
Description=Knotwire client
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=%s up --state %s
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`, program, quote(state))
}
