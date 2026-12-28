package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

// webDevice stands for the public page in sessions. It is not a hash, so no device has it.
const webDevice = "web"

type fromWeb struct{}

// Web is the admin page's access to all accounts, for a page on the server itself. Whoever
// signs in names the account. The session then carries it.
type Web struct {
	router      *router
	fingerprint [sha256.Size]byte
	server      string
}

// NewWeb uses the handler that also serves the devices. server is the address they join.
func NewWeb(devices http.Handler, fingerprint [sha256.Size]byte, server string) *Web {
	return &Web{devices.(*router), fingerprint, server}
}

func webKeyPath(dir string) string { return filepath.Join(dir, "web-key") }

// NewWebKey lets a public page on another machine use this server. It replaces the last one.
func NewWebKey(dir string) (string, error) {
	secret := proto.NewSecret()
	return secret, WriteFile(webKeyPath(dir), []byte(hash(secret)))
}

// serveWeb answers a public page on another machine.
func (r *router) serveWeb(w http.ResponseWriter, req *http.Request) {
	want, err := os.ReadFile(webKeyPath(r.dir))
	if err != nil || len(want) == 0 || !sameHash(string(want), hash(bearer(req))) {
		http.Error(w, "wrong web key", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// A check may wait for a gateway.
	c := http.NewResponseController(w)
	end := time.Now().Add(probeWait + 5*time.Second)
	c.SetReadDeadline(end)
	c.SetWriteDeadline(end)
	action := strings.TrimPrefix(req.URL.Path, proto.PathWeb)
	status, answer, err := (&Web{router: r}).Admin(req.Context(), req.Method, action, req.Header.Get(proto.HeaderSession), body)
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.WriteHeader(status)
	w.Write(answer)
}

func (b *Web) JoinKey(secret string) (key, server string, err error) {
	key, err = proto.EncodeJoinKey(secret, b.fingerprint)
	return key, b.server, err
}

// Admin runs an action of the account that the session or the sign-in names.
func (b *Web) Admin(ctx context.Context, method, action, session string, body []byte) (int, []byte, error) {
	account, id, _ := strings.Cut(session, ".")
	if action == "register" {
		return b.register(ctx, method, body)
	}
	signIn := action == "sign-in"
	if signIn {
		var req proto.AdminSignIn
		if json.Unmarshal(body, &req) != nil {
			return http.StatusBadRequest, []byte("invalid request"), nil
		}
		if account = req.Account; account == "" {
			account = DefaultAccount
		}
	}
	t, err := b.router.account(account)
	if err != nil {
		return 0, nil, err
	}
	if t == nil {
		// The same answers as for an account that exists.
		text := errSignIn.Error()
		if signIn {
			if _, err := checkPassword("", ""); err != nil { // takes as long, too
				return http.StatusServiceUnavailable, []byte(err.Error()), nil
			}
			text = errPassword.Error()
		}
		return http.StatusUnauthorized, []byte(text), nil
	}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, fromWeb{}, true), method, proto.PathAdmin+action, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set(proto.HeaderSession, id)
	w := &answer{header: http.Header{}, status: http.StatusOK}
	t.admin.ServeHTTP(w, r)
	if signIn && w.status == http.StatusOK {
		var s proto.AdminSession
		if err := json.Unmarshal(w.Bytes(), &s); err != nil {
			return 0, nil, err
		}
		s.Session = account + "." + s.Session
		b, err := json.Marshal(s)
		return w.status, b, err
	}
	return w.status, w.Bytes(), nil
}

// register creates an account and signs in to it.
func (b *Web) register(ctx context.Context, method string, body []byte) (int, []byte, error) {
	var req proto.AdminRegister
	if method != http.MethodPost || json.Unmarshal(body, &req) != nil {
		return http.StatusBadRequest, []byte("invalid request"), nil
	}
	err := invites{b.router.dir, time.Now}.register(req.Invite, req.Account, req.Password)
	status := http.StatusBadRequest
	switch {
	case err == nil:
		log.Printf("account %s registered", req.Account)
		body, err := json.Marshal(proto.AdminSignIn{Account: req.Account, Password: req.Password})
		if err != nil {
			return 0, nil, err
		}
		return b.Admin(ctx, method, "sign-in", "", body)
	case errors.Is(err, errInvite):
		status = http.StatusUnauthorized
	case errors.Is(err, errTaken):
		status = http.StatusConflict
	case errors.Is(err, errBusy):
		status = http.StatusServiceUnavailable
	case !errors.Is(err, errName) && !errors.Is(err, errPasswordLength):
		return 0, nil, err
	}
	return status, []byte(err.Error()), nil
}

// answer keeps a response in memory.
type answer struct {
	bytes.Buffer
	header http.Header
	status int
}

func (a *answer) Header() http.Header    { return a.header }
func (a *answer) WriteHeader(status int) { a.status = status }
