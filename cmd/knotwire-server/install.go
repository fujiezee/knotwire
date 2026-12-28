package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/fujiezee/knotwire/internal/client"
	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/service"
)

const (
	defaultNetwork = "10.77.0.0/16"
	defaultPort    = "8440"

	installScript = "https://github.com/fujiezee/knotwire/releases/latest/download/install.sh"
)

// account is the system user that runs the server, and the folder with its data.
type account struct {
	name     string
	uid, gid uint32
	data     string
}

// run starts this program as the account, so that all files in its folder belong to it.
func (a account) run(args ...string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	c := exec.Command(self, args...)
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: a.uid, Gid: a.gid}}
	var out, problem bytes.Buffer
	c.Stdout, c.Stderr = &out, &problem
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(problem.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// install sets up the server on this machine, or updates it.
func install(fs *flag.FlagSet, args []string) error {
	fs.String("address", "", "address where devices reach this server, for example 203.0.113.1")
	fs.String("web", "", "also serve the admin page to the internet at this domain, on ports 80 and 443")
	fs.String("site", "", "folder with a homepage for that domain; moves the admin page to /admin/")
	fs.Parse(args)
	if fs.NArg() != 0 {
		return errWrongArguments
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root; run it with sudo")
	}
	if service.Server.Foreign() {
		return errors.New("this machine already has a service for the server that was not made by this command; it stays as it is")
	}
	if !service.Server.Installed() {
		l, err := net.Listen("tcp", ":"+defaultPort)
		if err != nil {
			return fmt.Errorf("port %s is in use; is a server already running?", defaultPort)
		}
		l.Close()
	}
	a, err := serverAccount()
	if err != nil {
		return err
	}
	first := !hasPassword(a.data)
	setup := []string{"setup", "--data", a.data}
	changed, wrong := false, false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "data" || f.Name == "account" {
			wrong = true
		} else {
			v := f.Value.String()
			if f.Name == "site" && v != "" {
				v, _ = filepath.Abs(v)
			}
			setup, changed = append(setup, "--"+f.Name+"="+v), true
		}
	})
	if wrong {
		return errWrongArguments
	}
	note, err := a.run(setup...)
	if err != nil {
		return err
	}
	if err := service.Server.Install(a.name, "serve", "--data", a.data); err != nil {
		return err
	}
	if !answers() {
		return errors.New("installed, but the server does not answer; " + service.Server.LogHint())
	}
	fmt.Println("The server is running, and starts at every boot.")
	if !first && !changed {
		return nil
	}
	if note != "" {
		fmt.Println(note)
	}
	fmt.Printf("Open port %s for TCP and UDP in the firewall.\n", defaultPort)
	if first {
		password, err := a.run("admin-password", "--data", a.data)
		if err != nil {
			return err
		}
		fmt.Printf("\nPassword for the admin page, shown only now:\n\n  %s\n", password)
	}
	key, err := a.run("key", "--data", a.data)
	if err != nil {
		return err
	}
	fmt.Printf("\nConnect a device within one hour. Run this on it:\n\n  %s\n\n", joinLine(key))
	fmt.Println("For another device: sudo knotwire-server key, or \"Add device\" on the admin page (knotwire admin).")
	return nil
}

// hasPassword tells an update from a first installation, or from one that failed before the owner saw
// the password.
func hasPassword(data string) bool {
	var network struct{ Admin string }
	b, err := os.ReadFile(filepath.Join(data, "network.json"))
	return err == nil && json.Unmarshal(b, &network) == nil && network.Admin != ""
}

func answers() bool {
	for range 50 {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+defaultPort, time.Second); err == nil {
			c.Close()
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func joinLine(key string) string {
	return fmt.Sprintf("curl -fsSL %s | sh -s -- '%s'", installScript, key)
}

// setup is the part of install that runs as the server's own user. It prints what the owner should know.
func setup(fs *flag.FlagSet, dir *string, args []string) error {
	address, web, site := fs.String("address", "", ""), fs.String("web", "", ""), fs.String("site", "", "")
	fs.Parse(args)
	if _, err := control.Open(*dir); errors.Is(err, os.ErrNotExist) {
		if _, err := control.Init(*dir, netip.MustParsePrefix(defaultNetwork)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, fingerprint, err := control.Certificate(*dir)
	if err != nil {
		return err
	}
	c, err := control.LoadConfig(*dir)
	if err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "address":
			c.Address = *address
		case "web":
			c.Web = *web
		case "site":
			c.Site = *site
		}
	})
	if c.Address == "" {
		c.Address = c.Web
	}
	if c.Address == "" {
		ip, err := ownAddress()
		if err != nil {
			return errors.New("this machine's address is not known; give it with --address")
		}
		c.Address = ip.String()
		if ip.IsPrivate() {
			fmt.Printf("Devices reach it at %s, which works only in this local network. If the machine also has a\npublic address, use: sudo knotwire-server install --address <public address>\n", ip)
		}
	}
	api, err := client.NewAPI(c.Address, fingerprint, "")
	if err != nil {
		return err
	}
	c.Address = api.Host()
	return c.Save(*dir)
}

// ownAddress is the address this machine uses towards the internet. Nothing is sent.
func ownAddress() (netip.Addr, error) {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	a, err := netip.ParseAddrPort(c.LocalAddr().String())
	return a.Addr(), err
}

// become gives up root for the owner of a server's data. Otherwise a command run with sudo would leave
// files there that the server cannot read.
func become(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	folder, err := os.Stat(dir)
	if err != nil {
		return nil // reported when it is opened
	}
	file, err := os.Stat(filepath.Join(dir, "network.json"))
	if err != nil {
		return nil
	}
	d, f := folder.Sys().(*syscall.Stat_t), file.Sys().(*syscall.Stat_t)
	if d.Uid == 0 || d.Uid != f.Uid {
		return nil
	}
	return errors.Join(syscall.Setgroups([]int{int(d.Gid)}), syscall.Setgid(int(d.Gid)), syscall.Setuid(int(d.Uid)))
}
