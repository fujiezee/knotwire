// Command knotwire-server coordinates the devices of one Knotwire network.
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
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/stun"
	"github.com/fujiezee/knotwire/internal/version"
)

const usage = `Usage: knotwire-server <command> [flags]

  init     Create a network
  serve    Run the server
  key      Create a one-time join key
  devices  List devices
  remove   Remove a device: knotwire-server remove <name>
  version  Show the version

  renew         Extend or restore access: knotwire-server renew <device> [<days>|never]
  expire-after  How long access lasts after joining or renewal: <days>|never
  expire-idle   End access of devices that have not connected for: <days>|never

  rules     List access rules
  allow     Add a rule: knotwire-server allow <from> <to> <ports>
            Devices are names or '*'. <to> can also be a network such as 192.168.5.0/24.
            Ports are all, or a list like tcp/22,udp/5000-5010
  disallow  Remove a rule: knotwire-server disallow <number>
  restrict  Block everything without a rule: knotwire-server restrict on|off

  routes     List networks behind devices
  approve    Let devices use a network: knotwire-server approve <device> <network>
  unapprove  Withdraw that: knotwire-server unapprove <device> <network>
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "knotwire-server:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	home, _ := os.UserHomeDir()
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("data", filepath.Join(home, ".knotwire-server"), "data folder")
	switch cmd {
	case "version", "--version":
		fmt.Println(version.String())
		return nil
	case "init":
		network := fs.String("network", "10.77.0.0/16", "private address range")
		fs.Parse(args)
		p, err := netip.ParsePrefix(*network)
		if err != nil {
			return err
		}
		if _, err := control.Init(*dir, p); err != nil {
			return err
		}
		if _, _, err := control.Certificate(*dir); err != nil {
			return err
		}
		fmt.Printf("Created network %s in %s\n", p, *dir)
		return nil
	case "serve":
		listen := fs.String("listen", ":8440", "address to listen on")
		fs.Parse(args)
		return serve(*dir, *listen)
	case "key":
		ttl := fs.Duration("ttl", time.Hour, "how long the key is valid")
		fs.Parse(args)
		s, err := open(*dir)
		if err != nil {
			return err
		}
		_, fp, err := control.Certificate(*dir)
		if err != nil {
			return err
		}
		secret, err := s.AddJoinKey(*ttl)
		if err != nil {
			return err
		}
		key, err := proto.EncodeJoinKey(secret, fp)
		if err == nil {
			fmt.Println(key)
		}
		return err
	case "devices":
		fs.Parse(args)
		s, err := open(*dir)
		if err != nil {
			return err
		}
		return printDevices(s)
	case "renew", "expire-after", "expire-idle":
		fs.Parse(args)
		s, err := open(*dir)
		if err != nil {
			return err
		}
		if err := changeExpiry(s, cmd, fs.Args()); err != nil {
			return err
		}
		return printDevices(s)
	case "remove":
		fs.Parse(args)
		if fs.NArg() != 1 {
			return errors.New("give the name of one device")
		}
		s, err := open(*dir)
		if err != nil {
			return err
		}
		return s.Remove(fs.Arg(0))
	case "routes", "approve", "unapprove":
		fs.Parse(args)
		s, err := open(*dir)
		if err != nil {
			return err
		}
		switch {
		case cmd == "routes" && fs.NArg() == 0:
		case cmd != "routes" && fs.NArg() == 2:
			p, err := netip.ParsePrefix(fs.Arg(1))
			if err != nil {
				return err
			}
			if err := s.SetRoute(fs.Arg(0), p, cmd == "approve"); err != nil {
				return err
			}
		default:
			return errWrongArguments
		}
		return printRoutes(s)
	case "rules", "allow", "disallow", "restrict":
		fs.Parse(args)
		s, err := open(*dir)
		if err != nil {
			return err
		}
		if err := changeRules(s, cmd, fs.Args()); err != nil {
			return err
		}
		return printRules(s)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

const maxDays = 3650

// parseDays returns 0 for never.
func parseDays(s string) (time.Duration, error) {
	if s == "never" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxDays {
		return 0, fmt.Errorf("give a number of days from 1 to %d, or never", maxDays)
	}
	return time.Duration(n) * 24 * time.Hour, nil
}

func formatDays(d time.Duration, unset string) string {
	if d == 0 {
		return unset
	}
	return fmt.Sprintf("%d days", d/(24*time.Hour))
}

func changeExpiry(s *control.Store, cmd string, args []string) error {
	if cmd == "renew" && len(args) == 1 {
		return s.Renew(args[0], 0, false)
	}
	if cmd == "renew" && len(args) != 2 || cmd != "renew" && len(args) != 1 {
		return errWrongArguments
	}
	d, err := parseDays(args[len(args)-1])
	if err != nil {
		return err
	}
	switch cmd {
	case "renew":
		return s.Renew(args[0], d, d == 0)
	case "expire-after":
		return s.SetPolicy(func(p *control.Policy) { p.Life = d })
	default:
		return s.SetPolicy(func(p *control.Policy) { p.Idle = d })
	}
}

func printDevices(s *control.Store) error {
	devices, err := s.Status()
	if err != nil {
		return err
	}
	p, err := s.Policy()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESS\tLAST SEEN\tACCESS")
	for _, d := range devices {
		access := "no end date"
		switch {
		case d.Expired:
			access = "expired"
		case d.NoExpiry:
			access = "never expires"
		case !d.Ends.IsZero():
			access = "until " + d.Ends.Local().Format(time.DateOnly)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Name, d.Address, d.LastSeen.Local().Format(time.DateTime), access)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("Access after joining or renewal: %s. Without connecting: %s.\n",
		formatDays(p.Life, "no end date"), formatDays(p.Idle, "no limit"))
	return nil
}

var errWrongArguments = errors.New("wrong arguments; run knotwire-server without arguments for help")

func printRoutes(s *control.Store) error {
	routes, err := s.Routes()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NETWORK\tDEVICE\tSTATE")
	for _, r := range routes {
		state := "waiting for approval"
		if r.Approved && r.Offered {
			state = "approved"
		} else if r.Approved {
			state = "approved, but no longer offered"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Network, r.Device, state)
	}
	return w.Flush()
}

func changeRules(s *control.Store, cmd string, args []string) error {
	switch {
	case cmd == "rules" && len(args) == 0:
		return nil
	case cmd == "allow" && len(args) == 3:
		ports, err := proto.ParsePorts(args[2])
		if err != nil {
			return err
		}
		return s.Allow(control.Rule{From: args[0], To: args[1], Ports: ports})
	case cmd == "disallow" && len(args) == 1:
		_, rules, _, err := s.Rules()
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 || n > len(rules) {
			return fmt.Errorf("there is no rule %s", args[0])
		}
		return s.Disallow(n-1, rules[n-1])
	case cmd == "restrict" && len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		return s.Restrict(args[0] == "on")
	}
	return errWrongArguments
}

func printRules(s *control.Store) error {
	restricted, rules, outdated, err := s.Rules()
	if err != nil {
		return err
	}
	if restricted {
		fmt.Println("Restrictions are on. Only these rules allow access:")
	} else {
		fmt.Println("Restrictions are off. All devices can reach each other, and rules have no effect.")
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "RULE\tFROM\tTO\tPORTS")
	for i, r := range rules {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", i+1, r.From, r.To, proto.FormatPorts(r.Ports))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(outdated) > 0 {
		fmt.Printf("Too old for restrictions, or not connected since the update: %s\n", strings.Join(outdated, ", "))
	}
	return nil
}

func open(dir string) (*control.Store, error) {
	s, err := control.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no network in %s; run knotwire-server init first", dir)
	}
	return s, err
}

func serve(dir, listen string) error {
	s, err := open(dir)
	if err != nil {
		return err
	}
	cert, _, err := control.Certificate(dir)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	// STUN uses the same port number over UDP.
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(l.Addr().(*net.TCPAddr).AddrPort()))
	if err != nil {
		l.Close()
		return err
	}
	defer u.Close()
	go func() {
		if err := stun.Serve(u); !errors.Is(err, net.ErrClosed) {
			log.Printf("STUN stopped: %v", err)
		}
	}()
	srv := control.NewHTTPServer(s, cert)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("listening on %s (TCP and UDP)", l.Addr())
	if err := srv.ServeTLS(l, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
