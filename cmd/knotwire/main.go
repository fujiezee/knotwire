// Command knotwire connects this device to a Knotwire network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/admin"
	"github.com/fujiezee/knotwire/internal/client"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/names"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/service"
	"github.com/fujiezee/knotwire/internal/transport"
	"github.com/fujiezee/knotwire/internal/version"
)

const usage = `Usage: knotwire <command> [flags]

  join       Join a network: knotwire join <join key>
  up         Connect and stay connected (needs root)
  install    Connect now and at every boot (needs root)
  uninstall  Stop, and no longer connect at boot (needs root)
  status     List the devices in the network
  check      Find out why a connection does not work: knotwire check <address or device>:<port>
  admin      Open the admin page of this network on this device
  version    Show the version

  names          Use device names, as in ssh <name>: knotwire names on|off
  routes         List networks behind other devices
  accept-routes  Use those networks: knotwire accept-routes on|off
  offer          Give others access to a local network: knotwire offer 192.168.5.0/24
                 List all of them each time, or none to stop
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "knotwire:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	path := fs.String("state", client.DefaultPath(), "device file")
	switch cmd {
	case "version", "--version":
		fmt.Println(version.String())
		return nil
	case "join":
		server := fs.String("server", "", "server address, for a join key without one")
		name := fs.String("name", hostname(), "device name")
		fs.Parse(args)
		key, address := proto.SplitJoinKey(fs.Arg(0))
		if *server == "" {
			*server = address
		}
		if *server == "" || fs.NArg() != 1 {
			return errors.New("usage: knotwire join <join key>, or knotwire join --server <address> <join key> if the key has no @")
		}
		s, err := client.Join(ctx, *path, *server, *name, key)
		if err != nil {
			return err
		}
		fmt.Printf("Joined. This device is %s\n", s.Address)
		return nil
	case "up":
		port := fs.Uint("port", 47810, "UDP port for WireGuard")
		relayOnly := fs.Bool("relay-only", false, "never connect directly")
		fs.Parse(args)
		if *port > 65535 {
			return errors.New("invalid port")
		}
		return up(ctx, *path, uint16(*port), *relayOnly)
	case "install":
		fs.Parse(args)
		return install(*path)
	case "uninstall":
		fs.Parse(args)
		if os.Geteuid() != 0 {
			return errors.New("uninstall needs root; run it with sudo")
		}
		if err := service.Client.Uninstall(); err != nil {
			return err
		}
		// The client does this itself, unless it was killed.
		if err := names.Update(names.Path, nil); err != nil {
			return err
		}
		fmt.Println("Removed. This device is still a member of the network.")
		return nil
	case "names":
		fs.Parse(args)
		if fs.NArg() != 1 || fs.Arg(0) != "on" && fs.Arg(0) != "off" {
			return errors.New("usage: knotwire names on|off")
		}
		s, err := client.Load(*path)
		if err != nil {
			return err
		}
		s.NoNames = fs.Arg(0) == "off"
		return s.Save(*path)
	case "routes", "accept-routes", "offer":
		fs.Parse(args)
		return routes(ctx, *path, cmd, fs.Args())
	case "admin":
		listen := fs.String("listen", "127.0.0.1:8441", "address of the page on this device")
		fs.Parse(args)
		return adminPage(ctx, *path, *listen)
	case "check":
		fs.Parse(args)
		if fs.NArg() != 1 {
			return errors.New("usage: knotwire check <address or device>:<port>")
		}
		return check(ctx, *path, fs.Arg(0))
	case "status":
		fs.Parse(args)
		return status(ctx, *path)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func up(ctx context.Context, path string, port uint16, relayOnly bool) error {
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	api, err := s.API()
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("up needs root; run it with sudo")
	}
	if err := engine.CheckConflict(s.Network); err != nil {
		return err
	}
	t, err := tun.CreateTUN(engine.TunName, engine.MTU)
	if err != nil {
		return err
	}
	name, err := t.Name()
	if err != nil {
		t.Close()
		return err
	}
	host, _, _ := strings.Cut(systemName(), ".")
	defer names.Update(names.Path, nil)
	e, err := engine.New(t, s.PrivateKey, port, s.Network, s.Address, engine.Options{
		Transport:  transport.Config{Server: api.Host(), DialRelay: api.DialRelay, RelayOnly: relayOnly},
		Route:      func(p netip.Prefix, add bool) error { return engine.Route(name, p, add) },
		Names:      func(m map[string]netip.Addr) error { return names.Update(names.Path, m, host, systemName()) },
		ServerAddr: api.Addr,
	})
	if err != nil {
		return err
	}
	defer e.Close()
	if err := engine.Configure(name, s.Address, s.Network); err != nil {
		return err
	}
	log.Printf("%s is up on %s, UDP port %d", s.Address, name, e.Port())

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-e.Wait():
			cancel(errors.New("the tunnel interface closed"))
		case <-ctx.Done():
		}
	}()
	err = client.Run(ctx, api, e, 5*time.Second, func() engine.Settings {
		// Read again each time, so changes need no restart.
		if n, err := client.Load(path); err == nil {
			s = n
		}
		return s.Settings()
	})
	if err == nil && !errors.Is(context.Cause(ctx), context.Canceled) {
		err = context.Cause(ctx)
	}
	return err
}

func install(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root; run it with sudo")
	}
	// Two clients cannot share the network, so the service would never connect.
	if !service.Client.Installed() {
		if err := engine.CheckConflict(s.Network); err != nil {
			return fmt.Errorf("%w; if knotwire up is running, stop it first", err)
		}
	}
	if err := service.Client.Install("", "up", "--state", path); err != nil {
		return err
	}
	for range 50 {
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == s.Address {
				fmt.Printf("Installed. This device is %s and connects at every boot.\n", s.Address)
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("installed, but not connected yet; " + service.Client.LogHint())
}

func routes(ctx context.Context, path, cmd string, args []string) error {
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	switch {
	case cmd == "accept-routes" && len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		s.AcceptRoutes = args[0] == "on"
		err = s.Save(path)
	case cmd == "offer" && len(args) == 1 && args[0] == "none":
		s.Offers = nil
		err = s.Save(path)
	case cmd == "offer" && len(args) > 0 && len(args) <= proto.MaxRoutes:
		s.Offers = nil
		for _, a := range args {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				return err
			}
			if err := proto.ValidateRoute(p, s.Network); err != nil {
				return err
			}
			if !slices.Contains(s.Offers, p) {
				s.Offers = append(s.Offers, p)
			}
		}
		err = s.Save(path)
	case cmd != "routes" || len(args) != 0:
		return errors.New("wrong arguments; run knotwire without arguments for help")
	}
	if err != nil {
		return err
	}
	api, err := s.API()
	if err != nil {
		return err
	}
	r, err := api.Peers(ctx)
	if err != nil {
		return err
	}
	for _, p := range s.Offers {
		state := "waiting for approval on the server"
		if slices.Contains(r.Routes, p) {
			state = "approved"
		}
		fmt.Printf("This device offers %s: %s\n", p, state)
	}
	if s.AcceptRoutes {
		fmt.Println("This device uses networks behind other devices.")
	} else {
		fmt.Println("This device does not use networks behind other devices.")
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NETWORK\tTHROUGH")
	for _, p := range r.Peers {
		for _, n := range p.Routes {
			fmt.Fprintf(w, "%s\t%s\n", n, p.Name)
		}
	}
	return w.Flush()
}

func adminPage(ctx context.Context, path, listen string) error {
	a, err := netip.ParseAddrPort(listen)
	if err != nil || !a.Addr().IsLoopback() {
		return errors.New("the page can only be on this device, such as 127.0.0.1:8441")
	}
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	api, err := s.API()
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	host := l.Addr().String()
	srv := &http.Server{Handler: admin.Handler(host, client.Admin{State: s, API: api}), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	fmt.Printf("Admin page: http://%s\nPress Ctrl+C to close it.\n", host)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func check(ctx context.Context, path, target string) error {
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	api, err := s.API()
	if err != nil {
		return err
	}
	return client.Check(ctx, api, s, target, client.System, func(c proto.CheckStep) {
		result := "ok"
		if !c.OK {
			result = "FAIL"
		}
		// The text can come from another device, so it must not control the terminal.
		fmt.Printf("%-5s %s\n", result, strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return '?'
			}
			return r
		}, c.Name+": "+c.Detail))
	})
}

func status(ctx context.Context, path string) error {
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	api, err := s.API()
	if err != nil {
		return err
	}
	r, err := api.Peers(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESS\tLAST SEEN")
	fmt.Fprintf(w, "%s\t%s\tthis device\n", s.Name, s.Address)
	for _, p := range r.Peers {
		seen := p.LastSeen.Local().Format(time.DateTime)
		if time.Since(p.LastSeen) < 2*time.Minute {
			seen = "online"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.Address, seen)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if !r.Expires.IsZero() {
		fmt.Printf("Access of this device ends on %s.\n", r.Expires.Local().Format(time.DateOnly))
	}
	return nil
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

func systemName() string {
	h, _ := os.Hostname()
	return h
}

func hostname() string {
	h := systemName()
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	h = strings.Trim(notName.ReplaceAllString(h, "-"), "-")
	if h == "" {
		return "device"
	}
	return strings.TrimRight(h[:min(len(h), 63)], "-")
}
