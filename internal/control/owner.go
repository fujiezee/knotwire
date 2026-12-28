package control

import (
	"errors"
	"log"
	"net/http"

	"github.com/fujiezee/knotwire/internal/proto"
)

// owner answers the actions with which the account default manages the other accounts. They
// work on the public page only. It reports false for actions that it does not know.
func (a *admin) owner(w http.ResponseWriter, r *http.Request, action string) bool {
	if a.router == nil || r.Context().Value(fromWeb{}) == nil {
		return false
	}
	list := invites{a.router.dir, a.store.now}
	if r.Method == http.MethodGet {
		if action != "accounts" {
			return false
		}
		v, err := a.router.overview(list)
		reply(w, v, err)
		return true
	}
	switch action {
	case "invite", "uninvite", "limit", "suspend", "reset":
	default:
		return false
	}
	var c proto.OwnerChange
	if !read(w, r, &c) {
		return true
	}
	limits := Limits{c.Devices, c.RelayGB}
	var result any = struct{}{}
	err := func() error {
		switch action {
		case "invite":
			secret, err := list.add(c.Note, limits)
			result = proto.OwnerInvited{Secret: secret, Days: int(inviteLife / day)}
			return err
		case "uninvite":
			return list.remove(c.Invite)
		}
		if c.Account == DefaultAccount {
			return errors.New("this account manages the others")
		}
		t, err := a.router.account(c.Account)
		if err != nil {
			return err
		}
		if t == nil {
			return errors.New("there is no such account")
		}
		switch action {
		case "limit":
			return t.store.SetLimits(limits)
		case "suspend":
			return t.store.Suspend(c.On)
		}
		password, err := t.store.NewAdminPassword()
		result = proto.OwnerPassword{Password: password}
		return err
	}()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return true
	}
	log.Printf("owner: %s %s", action, c.Account)
	reply(w, result, nil)
	return true
}

func (r *router) overview(list invites) (out proto.OwnerState, err error) {
	out = proto.OwnerState{Accounts: []proto.OwnerAccount{}, Invites: []proto.OwnerInvite{}}
	r.mu.Lock()
	names, err := r.load()
	tenants := make([]*tenant, len(names))
	for i, name := range names {
		tenants[i] = r.tenants[name]
	}
	r.mu.Unlock()
	if err != nil {
		return out, err
	}
	for i, t := range tenants {
		v := proto.OwnerAccount{Name: names[i], Relayed: t.meter.bytes()}
		err := t.store.view(func(st *state) error {
			now := t.store.now()
			v.Devices, v.MaxDevices, v.RelayGB, v.Suspended = len(st.Devices), st.Limits.Devices, st.Limits.RelayGB, st.Suspended
			for _, d := range st.Devices {
				if !st.expired(&d, now) && now.Sub(d.LastSeen) <= onlineFor {
					v.Online++
				}
			}
			if !st.Created.IsZero() {
				v.Created = &st.Created
			}
			return nil
		})
		if err != nil {
			log.Printf("account %s: %v", names[i], err)
			v.Damaged = true
		}
		out.Accounts = append(out.Accounts, v)
	}
	all, err := list.list()
	now := list.now()
	for _, i := range all {
		out.Invites = append(out.Invites, proto.OwnerInvite{
			ID: i.ID, Note: i.Note, Devices: i.Limits.Devices, RelayGB: i.Limits.RelayGB,
			Expires: i.Expires, Expired: !now.Before(i.Expires), Account: i.Account,
		})
	}
	return out, err
}
