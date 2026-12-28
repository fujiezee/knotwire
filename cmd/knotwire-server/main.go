// Command knotwire-server coordinates the devices of Knotwire networks.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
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

	"golang.org/x/crypto/acme/autocert"

	"github.com/fujiezee/knotwire/internal/admin"
	"github.com/fujiezee/knotwire/internal/client"
	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/service"
	"github.com/fujiezee/knotwire/internal/stun"
	"github.com/fujiezee/knotwire/internal/version"
)

const usage = `Usage: knotwire-server <command> [flags]

  install    Set up the server on this machine and start it at every boot (needs root)
             --address <address> is where devices reach it; --web <domain> puts the admin page on the internet
             Run it again after an update. It keeps the network and the settings
  uninstall  Stop the server, and no longer start it at boot (needs root). The data stays

  init     Create a network
  serve    Run the server
  key      Create a one-time join key
  devices  List devices
  remove   Remove a device: knotwire-server remove <name>
  version  Show the version

  add-account  Create an account with its own separate network: knotwire-server add-account <name>
  accounts     List accounts with their devices and relayed traffic
  limit        Limit an account: knotwire-server limit --account <name> --devices 10 --relay-gb 5
               Relayed traffic is counted by calendar month; 0 means no limit
  suspend      Stop an account without deleting it: knotwire-server suspend --account <name>
  resume       Let it work again
               Other commands manage another account's network with --account <name>

  admin-password  Create a new password for the admin page, which devices open with: knotwire admin

  web             Run only the public admin page here, for a server on another machine
  web-key         Create the key that such a page needs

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
             Add --for laptop,phone to let only those devices use it
  unapprove  Withdraw that: knotwire-server unapprove <device> <network>
  check      See if a device may connect: knotwire-server check <device> <address>:<port>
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
	dir := fs.String("data", defaultData(home), "data folder")
	account := fs.String("account", control.DefaultAccount, "account whose network to manage")
	switch cmd {
	case "version", "--version":
		fmt.Println(version.String())
		return nil
	case "install":
		return install(fs, args)
	case "setup":
		return setup(fs, dir, args)
	case "uninstall":
		fs.Parse(args)
		if os.Geteuid() != 0 {
			return errors.New("uninstall needs root; run it with sudo")
		}
		if service.Server.Foreign() {
			return errors.New("this service was not made by knotwire-server install")
		}
		if err := service.Server.Uninstall(); err != nil {
			return err
		}
		fmt.Println("Removed. The network and its data are still in place.")
		return nil
	case "init":
		network := fs.String("network", defaultNetwork, "private address range")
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
	case "add-account":
		network := fs.String("network", defaultNetwork, "private address range; accounts may use the same one")
		fs.Parse(args)
		if fs.NArg() != 1 {
			return errWrongArguments
		}
		if _, err := open(*dir, control.DefaultAccount); err != nil {
			return err
		}
		p, err := netip.ParsePrefix(*network)
		if err != nil {
			return err
		}
		if _, err := control.AddAccount(*dir, fs.Arg(0), p); err != nil {
			return err
		}
		fmt.Printf("Added. Create a join key with: knotwire-server key --account %s\n", fs.Arg(0))
		return nil
	case "accounts":
		fs.Parse(args)
		return printAccounts(*dir)
	case "limit":
		devices := fs.Int("devices", 0, "most devices, 0 for no limit")
		relay := fs.Int("relay-gb", 0, "most relayed traffic in a month, 0 for no limit")
		fs.Parse(args)
		if fs.NArg() != 0 || fs.NFlag() == 0 {
			return errWrongArguments
		}
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		l, _, err := s.Limits()
		if err != nil {
			return err
		}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "devices":
				l.Devices = *devices
			case "relay-gb":
				l.RelayGB = *relay
			}
		})
		if err := s.SetLimits(l); err != nil {
			return err
		}
		return printAccounts(*dir)
	case "suspend", "resume":
		fs.Parse(args)
		if fs.NArg() != 0 || *account == control.DefaultAccount {
			return errors.New("name an account other than default with --account")
		}
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		if err := s.Suspend(cmd == "suspend"); err != nil {
			return err
		}
		return printAccounts(*dir)
	case "serve":
		listen := fs.String("listen", ":8440", "address to listen on")
		domain := fs.String("web", "", "also serve the admin page to the internet at this domain, on ports 80 and 443")
		site := fs.String("site", "", "folder with a homepage for that domain; moves the admin page to /admin/")
		fs.Parse(args)
		return serve(*dir, *listen, *domain, *site)
	case "key":
		ttl := fs.Duration("ttl", time.Hour, "how long the key is valid")
		fs.Parse(args)
		s, err := open(*dir, *account)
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
		if err != nil {
			return err
		}
		c, err := control.LoadConfig(*dir)
		if err != nil {
			return err
		}
		if c.Address != "" {
			key += "@" + c.Address
			fmt.Fprintf(os.Stderr, "Run this on the device:\n\n  %s\n\nOr, if Knotwire is installed there, use the key:\n\n", joinLine(key))
		}
		fmt.Println(key)
		return nil
	case "admin-password":
		fs.Parse(args)
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		password, err := s.NewAdminPassword()
		if err == nil {
			fmt.Println(password)
		}
		return err
	case "web-key":
		fs.Parse(args)
		if _, err := open(*dir, control.DefaultAccount); err != nil {
			return err
		}
		_, fp, err := control.Certificate(*dir)
		if err != nil {
			return err
		}
		secret, err := control.NewWebKey(*dir)
		if err != nil {
			return err
		}
		key, err := proto.EncodeJoinKey(secret, fp)
		if err == nil {
			fmt.Println(key)
		}
		return err
	case "web":
		domain := fs.String("domain", "", "domain that leads to this machine")
		site := fs.String("site", "", "folder with a homepage for that domain; moves the admin page to /admin/")
		server := fs.String("server", "", "server address, for example 203.0.113.1:8440")
		keyFile := fs.String("key-file", "", "file with the key from: knotwire-server web-key")
		fs.Parse(args)
		if *domain == "" || *server == "" || *keyFile == "" || fs.NArg() != 0 {
			return errors.New("usage: knotwire-server web --domain <domain> --server <address> --key-file <file> [--site <folder>]")
		}
		key, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		web, err := client.NewWeb(*server, string(key))
		if err != nil {
			return err
		}
		return servePage(*dir, *domain, *site, web)
	case "devices":
		fs.Parse(args)
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		return printDevices(s)
	case "renew", "expire-after", "expire-idle":
		fs.Parse(args)
		s, err := open(*dir, *account)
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
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		return s.Remove(fs.Arg(0))
	case "check":
		fs.Parse(args)
		s, err := open(*dir, *account)
		if err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return errWrongArguments
		}
		to, err := netip.ParseAddrPort(fs.Arg(1))
		if err != nil || !to.Addr().Is4() || to.Port() == 0 {
			return errors.New("give an IPv4 address with a port, such as 192.168.5.10:22")
		}
		steps, err := s.Check(fs.Arg(0), to)
		if err != nil {
			return err
		}
		for _, c := range steps {
			if !c.OK {
				fmt.Printf("%-5s %s: %s\n", "FAIL", c.Name, c.Detail)
				return errors.New("the connection is not possible")
			}
			fmt.Printf("%-5s %s: %s\n", "ok", c.Name, c.Detail)
		}
		return nil
	case "routes", "approve", "unapprove":
		var users []string
		if cmd == "approve" {
			fs.Func("for", "only these devices may use the network, separated by commas", func(v string) error {
				users = strings.Split(v, ",")
				return nil
			})
		}
		fs.Parse(args)
		if fs.NArg() > 2 { // flags after the network
			names := fs.Args()[:2]
			fs.Parse(fs.Args()[2:])
			if fs.NArg() != 0 {
				return errWrongArguments
			}
			fs.Parse(append([]string{"--"}, names...))
		}
		s, err := open(*dir, *account)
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
			if err := s.SetRoute(fs.Arg(0), p, cmd == "approve", users...); err != nil {
				return err
			}
		default:
			return errWrongArguments
		}
		return printRoutes(s)
	case "rules", "allow", "disallow", "restrict":
		fs.Parse(args)
		s, err := open(*dir, *account)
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

func printAccounts(dir string) error {
	names, err := control.Accounts(dir)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT\tDEVICES\tRELAYED THIS MONTH\tSTATE")
	for _, name := range names {
		s, err := open(dir, name)
		if err != nil {
			return err
		}
		list, err := s.Status()
		if err != nil {
			return err
		}
		limits, suspended, err := s.Limits()
		if err != nil {
			return err
		}
		relayed, err := s.Relayed()
		if err != nil {
			return err
		}
		of := func(limit int) string {
			if limit == 0 {
				return ""
			}
			return fmt.Sprintf(" of %d", limit)
		}
		state := "active"
		if suspended {
			state = "suspended"
		}
		fmt.Fprintf(w, "%s\t%d%s\t%.2f%s GB\t%s\n", name, len(list), of(limits.Devices), float64(relayed)/1e9, of(limits.RelayGB), state)
	}
	return w.Flush()
}

func printRoutes(s *control.Store) error {
	routes, err := s.Routes()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NETWORK\tDEVICE\tFOR\tSTATE")
	for _, r := range routes {
		state := "waiting for approval"
		if r.Approved && r.Offered {
			state = "approved"
		} else if r.Approved {
			state = "approved, but no longer offered"
		}
		users := "all devices"
		switch {
		case !r.Approved:
			users = "-"
		case r.Limited && len(r.Users) == 0:
			users = "no device"
		case r.Limited:
			users = strings.Join(r.Users, ", ")
		}
		if r.Outdated && r.Approved {
			state = "closed until the client on " + r.Device + " is updated"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Network, r.Device, users, state)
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

func open(dir, account string) (*control.Store, error) {
	if err := become(dir); err != nil {
		return nil, err
	}
	s, err := control.OpenAccount(dir, account)
	if errors.Is(err, os.ErrPermission) {
		return nil, fmt.Errorf("no access to %s; run the command with sudo", dir)
	}
	if errors.Is(err, os.ErrNotExist) {
		if account != control.DefaultAccount {
			return nil, fmt.Errorf("there is no account %s; create it with: knotwire-server add-account %s", account, account)
		}
		return nil, fmt.Errorf("no network in %s; run knotwire-server init first", dir)
	}
	return s, err
}

// webServers serve the admin page at domain. The certificate comes from Let's Encrypt, which
// checks over these ports that the domain leads here.
func webServers(dir, domain string, page http.Handler) (secure, plain *http.Server) {
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domain),
		Cache:      autocert.DirCache(filepath.Join(dir, "certificates")),
	}
	conf := m.TLSConfig()
	conf.MinVersion = tls.VersionTLS12
	server := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr: addr, Handler: h, TLSConfig: conf, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: time.Minute,
		}
	}
	return server(":443", page), server(":80", m.HTTPHandler(nil))
}

// openSite opens a homepage folder. Links in it cannot lead out of the folder.
func openSite(folder string) (iofs.FS, error) {
	if folder == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	return root.FS(), nil
}

// servePage runs only the public page, for a server on another machine.
func servePage(dir, domain, site string, b admin.Backend) error {
	home, err := openSite(site)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	secure, plain := webServers(dir, domain, admin.Public(domain, b, home))
	failed := make(chan error, 2)
	go func() { failed <- secure.ListenAndServeTLS("", "") }()
	go func() { failed <- plain.ListenAndServe() }()
	log.Printf("admin page at https://%s", domain)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(secure.Shutdown(c), plain.Shutdown(c))
	}
}

func serve(dir, listen, domain, site string) error {
	c, err := control.LoadConfig(dir)
	if err != nil {
		return err
	}
	if domain == "" {
		domain = c.Web
	}
	if site == "" {
		site = c.Site
	}
	home, err := openSite(site)
	if err != nil {
		return err
	}
	// Not with open: that gives up root, which a server started as root may need for its ports.
	if _, err := control.OpenAccount(dir, control.DefaultAccount); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no network in %s; run knotwire-server init first", dir)
	} else if err != nil {
		return err
	}
	cert, fingerprint, err := control.Certificate(dir)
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
	srv := control.NewHTTPServer(dir, cert)
	defer control.Stop(srv.Handler)
	servers := []*http.Server{srv}
	failed := make(chan error, 3)
	if domain != "" {
		_, port, _ := net.SplitHostPort(l.Addr().String())
		web := control.NewWeb(srv.Handler, fingerprint, net.JoinHostPort(domain, port))
		secure, plain := webServers(dir, domain, admin.Public(domain, web, home))
		servers = append(servers, secure, plain)
		go func() { failed <- secure.ListenAndServeTLS("", "") }()
		go func() { failed <- plain.ListenAndServe() }()
		log.Printf("admin page at https://%s", domain)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			s.Shutdown(c)
		}
	}()
	log.Printf("listening on %s (TCP and UDP)", l.Addr())
	go func() { failed <- srv.ServeTLS(l, "", "") }()
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
