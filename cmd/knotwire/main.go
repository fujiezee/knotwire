// Command knotwire connects this device to a Knotwire network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/client"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/service"
	"github.com/fujiezee/knotwire/internal/transport"
)

const usage = `Usage: knotwire <command> [flags]

  join       Join a network: knotwire join --server <address> <join key>
  up         Connect and stay connected (needs root)
  install    Connect now and at every boot (needs root)
  uninstall  Stop, and no longer connect at boot (needs root)
  status     List the devices in the network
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
	case "join":
		server := fs.String("server", "", "server address, for example 192.168.1.4:8440")
		name := fs.String("name", hostname(), "device name")
		fs.Parse(args)
		if *server == "" || fs.NArg() != 1 {
			return errors.New("usage: knotwire join --server <address> <join key>")
		}
		s, err := client.Join(ctx, *path, *server, *name, fs.Arg(0))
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
		if err := service.Uninstall(); err != nil {
			return err
		}
		fmt.Println("Removed. This device is still a member of the network.")
		return nil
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
	e, err := engine.New(t, s.PrivateKey, port, s.Network, s.Address, transport.Config{
		Server: api.Host(), DialRelay: api.DialRelay, RelayOnly: relayOnly,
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
	err = client.Run(ctx, api, e, 5*time.Second, e.Endpoints)
	if err == nil && !errors.Is(context.Cause(ctx), context.Canceled) {
		err = context.Cause(ctx)
	}
	return err
}

func install(path string) error {
	s, err := client.Load(path)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root; run it with sudo")
	}
	// Two clients cannot share the network, so the service would never connect.
	if !service.Installed() {
		if err := engine.CheckConflict(s.Network); err != nil {
			return fmt.Errorf("%w; if knotwire up is running, stop it first", err)
		}
	}
	if err := service.Install(path); err != nil {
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
	return errors.New("installed, but not connected yet; " + service.LogHint)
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
	peers, err := api.Peers(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESS\tLAST SEEN")
	fmt.Fprintf(w, "%s\t%s\tthis device\n", s.Name, s.Address)
	for _, p := range peers {
		seen := p.LastSeen.Local().Format(time.DateTime)
		if time.Since(p.LastSeen) < 2*time.Minute {
			seen = "online"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.Address, seen)
	}
	return w.Flush()
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

func hostname() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	h = strings.Trim(notName.ReplaceAllString(h, "-"), "-")
	if h == "" {
		return "device"
	}
	return strings.TrimRight(h[:min(len(h), 63)], "-")
}
