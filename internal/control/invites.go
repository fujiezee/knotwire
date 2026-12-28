package control

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fujiezee/knotwire/internal/proto"
)

const (
	inviteLife  = 30 * day
	maxInvites  = 1000
	maxNote     = 100
	hostedRange = "10.77.0.0/16"
)

var (
	errInvite = errors.New("this invitation is wrong, used or expired")
	errTaken  = errors.New("this account name is taken")
	errName   = errors.New("an account name has 3 to 32 lowercase letters, digits and hyphens")

	reserved = []string{DefaultAccount, "admin", "administrator", "api", "knotwire", "root", "support", "system", "web", "www"}
)

// invite lets one person create an account.
type invite struct {
	ID      string    `json:"id"` // names it on the page; the secret is only shown once
	Hash    string    `json:"hash"`
	Note    string    `json:"note,omitempty"`
	Limits  Limits    `json:"limits"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Account string    `json:"account,omitempty"` // who used it
}

func (i *invite) open(now time.Time) bool { return i.Account == "" && now.Before(i.Expires) }

// invites keeps the invitations of a data folder in one file.
type invites struct {
	dir string
	now func() time.Time
}

func (v invites) path() string { return filepath.Join(v.dir, "invites.json") }

func (v invites) list() (out []invite, err error) {
	b, err := os.ReadFile(v.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

func (v invites) update(f func([]invite) ([]invite, error)) error {
	return locked(filepath.Join(v.dir, "invites.lock"), func() error {
		list, err := v.list()
		if err != nil {
			return err
		}
		if list, err = f(list); err != nil {
			return err
		}
		b, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		return WriteFile(v.path(), b)
	})
}

func (v invites) add(note string, limits Limits) (secret string, err error) {
	if err := limits.validate(); err != nil {
		return "", err
	}
	if note = strings.TrimSpace(note); utf8.RuneCountInString(note) > maxNote {
		return "", errors.New("the note is too long")
	}
	secret = proto.NewSecret()
	return secret, v.update(func(list []invite) ([]invite, error) {
		if len(list) >= maxInvites {
			return nil, errors.New("too many invitations; delete some")
		}
		now := v.now()
		return append(list, invite{
			ID: proto.NewSecret()[:12], Hash: hash(secret), Note: note, Limits: limits, Created: now, Expires: now.Add(inviteLife),
		}), nil
	})
}

func (v invites) remove(id string) error {
	return v.update(func(list []invite) ([]invite, error) {
		n := len(list)
		list = slices.DeleteFunc(list, func(i invite) bool { return i.ID == id })
		if len(list) == n {
			return nil, errors.New("there is no such invitation")
		}
		return list, nil
	})
}

func find(list []invite, secret string, now time.Time) int {
	h := hash(secret)
	return slices.IndexFunc(list, func(i invite) bool { return sameHash(i.Hash, h) && i.open(now) })
}

// register creates an account for an invitation.
func (v invites) register(secret, name, password string) error {
	list, err := v.list()
	if err != nil {
		return err
	}
	if find(list, secret, v.now()) < 0 {
		return errInvite // before the slow work
	}
	if len(name) < 3 || len(name) > 32 || !validName.MatchString(name) {
		return errName
	}
	if slices.Contains(reserved, name) {
		return errTaken
	}
	h, err := slowHash(password)
	if err != nil {
		return err
	}
	return v.update(func(list []invite) ([]invite, error) {
		i := find(list, secret, v.now()) // someone else may have used it by now
		if i < 0 {
			return nil, errInvite
		}
		_, err := create(accountDir(v.dir, name), netip.MustParsePrefix(hostedRange), func(st *state) {
			st.Admin, st.Limits, st.Created = h, list[i].Limits, v.now()
		})
		if errors.Is(err, errExists) {
			return nil, errTaken
		}
		if err != nil {
			return nil, err
		}
		list[i].Account = name
		return list, nil
	})
}
