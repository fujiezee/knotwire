package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"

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

func (b *Web) JoinKey(secret string) (key, server string, err error) {
	key, err = proto.EncodeJoinKey(secret, b.fingerprint)
	return key, b.server, err
}

// Admin runs an action of the account that the session or the sign-in names.
func (b *Web) Admin(ctx context.Context, method, action, session string, body []byte) (int, []byte, error) {
	account, id, _ := strings.Cut(session, ".")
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

// answer keeps a response in memory.
type answer struct {
	bytes.Buffer
	header http.Header
	status int
}

func (a *answer) Header() http.Header    { return a.header }
func (a *answer) WriteHeader(status int) { a.status = status }
