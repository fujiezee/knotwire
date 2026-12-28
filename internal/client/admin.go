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
	r, err := http.NewRequestWithContext(ctx, method, a.API.base+proto.PathAdmin+action, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Authorization", "Bearer "+a.API.token)
	r.Header.Set(proto.HeaderSession, session)
	patient := *a.API.http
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
