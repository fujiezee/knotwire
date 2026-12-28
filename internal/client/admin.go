package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

// Admin connects the admin page to the server.
type Admin struct {
	State *State
	API   *API
}

func (a Admin) Admin(ctx context.Context, method, action, session string, body []byte) (int, []byte, error) {
	return a.API.admin(ctx, method, proto.PathAdmin+action, session, body)
}

// Web connects a public admin page on another machine to the server.
type Web struct {
	api         *API
	fingerprint [sha256.Size]byte
}

// NewWeb takes the key that knotwire-server web-key printed.
func NewWeb(server, key string) (*Web, error) {
	secret, fp, err := proto.DecodeJoinKey(key)
	if err != nil {
		return nil, errors.New("this is not a valid web key")
	}
	api, err := NewAPI(server, fp, secret)
	return &Web{api, fp}, err
}

func (w *Web) Admin(ctx context.Context, method, action, session string, body []byte) (int, []byte, error) {
	status, answer, err := w.api.admin(ctx, method, proto.PathWeb+action, session, body)
	if err == nil && status == http.StatusForbidden {
		err = errors.New(strings.TrimSpace(string(answer)))
	}
	return status, answer, err
}

func (w *Web) JoinKey(secret string) (key, server string, err error) {
	key, err = proto.EncodeJoinKey(secret, w.fingerprint)
	return key, w.api.Host(), err
}

func (a *API) admin(ctx context.Context, method, path, session string, body []byte) (int, []byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set(proto.HeaderSession, session)
	patient := *a.http
	patient.Timeout = 30 * time.Second // a check waits for the gateway
	resp, err := patient.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, answer, err
}

// JoinKey adds the certificate's fingerprint, which this device pinned when it joined.
func (a Admin) JoinKey(secret string) (key, server string, err error) {
	var fp [sha256.Size]byte
	b, err := base64.RawURLEncoding.DecodeString(a.State.Fingerprint)
	if err != nil || len(b) != len(fp) {
		return "", "", errors.New("the saved server fingerprint is damaged")
	}
	copy(fp[:], b)
	key, err = proto.EncodeJoinKey(secret, fp)
	return key, strings.TrimPrefix(a.State.Server, "https://"), err
}
