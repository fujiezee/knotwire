// Package client joins a network and keeps the tunnel in step with the server.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/relay"
)

// ErrRejected means the server no longer accepts this device or key.
var ErrRejected = errors.New("the server rejected this device")

var errNotFound = errors.New("server: not found")

// ErrExpired means the device keeps its place, but has no access until the owner renews it.
var ErrExpired = errors.New("this device's access has expired; ask the owner to renew it on the server")

// ErrSuspended is a kind of ErrExpired: the device is a member, but has no access for now.
var ErrSuspended error = suspended{}

type suspended struct{}

func (suspended) Error() string        { return "this account is suspended; ask the owner of the server" }
func (suspended) Is(target error) bool { return target == ErrExpired }

type API struct {
	base   string
	token  string
	tls    *tls.Config
	http   *http.Client
	remote atomic.Value // netip.Addr
}

// Host is the server's host and port, which also answers STUN over UDP.
// Addr is the address the server was last reached at.
func (a *API) Addr() netip.Addr {
	addr, _ := a.remote.Load().(netip.Addr)
	return addr
}

func (a *API) Host() string { return strings.TrimPrefix(a.base, "https://") }

// DialRelay opens a connection to the relay on the server.
func (a *API) DialRelay(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conf := a.tls.Clone()
	conf.NextProtos = []string{"http/1.1"} // HTTP/2 has no upgrade
	c, err := (&tls.Dialer{Config: conf}).DialContext(ctx, "tcp", a.Host())
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r, err := http.NewRequest(http.MethodGet, a.base+relay.Path, nil)
	if err == nil {
		r.Header.Set("Authorization", "Bearer "+a.token)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", relay.Protocol)
		err = r.Write(c)
	}
	br := bufio.NewReaderSize(c, 32<<10)
	if err == nil {
		var resp *http.Response
		if resp, err = http.ReadResponse(br, r); err == nil && resp.StatusCode != http.StatusSwitchingProtocols {
			err = fmt.Errorf("relay: %s", resp.Status)
		}
	}
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	c.SetDeadline(time.Time{})
	return c, br, nil
}

// NewAPI talks to one server and trusts only the certificate with the given fingerprint.
func NewAPI(server string, fingerprint [sha256.Size]byte, token string) (*API, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" {
		return nil, fmt.Errorf("invalid server address %q", server)
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "8440")
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The usual checks are replaced by the pinned fingerprint below.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].Raw) != fingerprint {
				return errors.New("the server's certificate does not match the join key")
			}
			return nil
		},
	}
	a := &API{base: "https://" + u.Host, token: token, tls: conf}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
				a.remote.Store(ap.Addr().Unmap())
			}
		}
		return c, err
	}
	a.http = &http.Client{
		Timeout: 10 * time.Second,
		// No proxy: the server is reached directly, often on the local network.
		Transport: &http.Transport{TLSClientConfig: conf, IdleConnTimeout: 90 * time.Second, DialContext: dial},
	}
	return a, nil
}

func (a *API) call(ctx context.Context, method, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.http.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 8<<20)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(body, 200))
		if resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("%w: %s", ErrRejected, strings.TrimSpace(string(msg)))
		}
		if resp.StatusCode == http.StatusForbidden {
			if strings.Contains(string(msg), "suspended") {
				return ErrSuspended
			}
			return ErrExpired
		}
		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		return fmt.Errorf("server: %s", strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(body).Decode(out)
}

func (a *API) Join(ctx context.Context, req proto.JoinRequest) (r proto.JoinResponse, err error) {
	return r, a.call(ctx, http.MethodPost, proto.PathJoin, req, &r)
}

func (a *API) Sync(ctx context.Context, endpoints []netip.AddrPort, offers []netip.Prefix, results []proto.ProbeResult) (r proto.SyncResponse, err error) {
	return r, a.call(ctx, http.MethodPost, proto.PathSync, proto.SyncRequest{
		Endpoints: endpoints, Filters: true, Offers: offers, RouteTools: true, Results: results,
	}, &r)
}

// Check waits longer than other calls, because the server may have to ask a gateway.
func (a *API) Check(ctx context.Context, to netip.AddrPort) (r proto.CheckResponse, err error) {
	patient := *a.http
	patient.Timeout = 30 * time.Second
	b := &API{base: a.base, token: a.token, tls: a.tls, http: &patient}
	err = b.call(ctx, http.MethodPost, proto.PathCheck, proto.CheckRequest{To: to}, &r)
	if errors.Is(err, errNotFound) {
		err = errors.New("the server is too old for this command")
	}
	return r, err
}

func (a *API) Peers(ctx context.Context) (r proto.SyncResponse, err error) {
	return r, a.call(ctx, http.MethodGet, proto.PathSync, nil, &r)
}
