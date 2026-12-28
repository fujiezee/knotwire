// Package service runs the client or the server in the background and starts it at boot.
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

// Service is a program that the system runs in the background.
type Service struct {
	name       string // for the system
	about      string
	program    string // where only root can change it
	definition string
	log        string // macOS only
	lowPorts   bool   // may listen on ports below 1024 without being root
}

// Installed reports whether the service definition exists.
func (s Service) Installed() bool {
	_, err := os.Stat(s.definition)
	return err == nil
}

// Foreign reports whether someone else made a service with this name, which must not be replaced.
func (s Service) Foreign() bool {
	b, err := os.ReadFile(s.definition)
	return err == nil && !strings.Contains(string(b), s.program)
}

// Install copies the running program to a folder only root can change, then starts it with args at
// once and at every boot. It replaces an earlier installation. An empty user means root.
func (s Service) Install(user string, args ...string) error {
	for _, a := range args {
		if strings.ContainsAny(a, "\r\n") {
			return errors.New("an argument of the service contains a line break")
		}
	}
	if err := s.copyProgram(); err != nil {
		return err
	}
	if err := s.stop(); err != nil {
		return err
	}
	if err := writeFile(s.definition, strings.NewReader(s.render(user, args)), 0o644); err != nil {
		return err
	}
	if err := s.prepareLog(user); err != nil {
		return err
	}
	return s.start()
}

// Uninstall stops the service and removes what Install added. Its data stays.
func (s Service) Uninstall() error {
	if !s.Installed() {
		return ErrNotInstalled
	}
	if err := s.stop(); err != nil {
		return err
	}
	if err := os.Remove(s.definition); err != nil {
		return err
	}
	if err := os.Remove(s.program); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.cleanup()
}

func (s Service) copyProgram() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if src, err = filepath.EvalSymlinks(src); err != nil {
		return err
	}
	if src == s.program {
		return nil
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(filepath.Dir(s.program), 0o755); err != nil {
		return err
	}
	return writeFile(s.program, f, 0o755)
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

func (s Service) launchdPlist(user string, args []string) string {
	esc := func(s string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var list, as string
	for _, a := range append([]string{s.program}, args...) {
		list += "\t\t<string>" + esc(a) + "</string>\n"
	}
	if user != "" {
		as = "\t<key>UserName</key>\n\t<string>" + esc(user) + "</string>\n"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
%s	<key>ProgramArguments</key>
	<array>
%s	</array>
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
`, esc(s.name), as, list, esc(s.log))
}

func (s Service) systemdUnit(user string, args []string) string {
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
	}
	command := s.program
	for _, a := range args {
		command += " " + quote(a)
	}
	var more string
	if user != "" {
		more = "User=" + user + "\nNoNewPrivileges=yes\nProtectSystem=full\nPrivateTmp=yes\n"
	}
	if s.lowPorts {
		more += "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
	}
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=%s
Restart=always
RestartSec=10
%s
[Install]
WantedBy=multi-user.target
`, s.about, command, more)
}
