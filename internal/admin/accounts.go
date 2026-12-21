// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/store"
)

type account struct {
	// ID is the number that the log of the server has for it.
	ID          uint64   `json:"id"`
	Address     string   `json:"address"`
	Aliases     []string `json:"aliases"`
	Name        string   `json:"name"`
	UsedBytes   int64    `json:"usedBytes"`
	QuotaBytes  *int64   `json:"quotaBytes"`
	HasPassword bool     `json:"hasPassword"`
	Suspended   bool     `json:"suspended"`
	// Receiving, Sending and Reading are what it can do now.
	Receiving bool      `json:"receiving"`
	Sending   bool      `json:"sending"`
	Reading   bool      `json:"reading"`
	CreatedAt time.Time `json:"createdAt"`
	// FromDirectory: it comes from the directory (MISIV_DIRECTORY_URL). GoneSince is when the
	// directory no longer had it: nobody can log in and no mail comes in, and 30 days later it is
	// removed.
	FromDirectory bool       `json:"fromDirectory"`
	GoneSince     *time.Time `json:"goneSince"`
	// SendsAs are the domains it can send every address of, besides its own: * is all of them.
	SendsAs []string `json:"sendsAs"`
	// RecipientsPerHour is how many it can send to in an hour, 0 for no limit, or null for what
	// the server says.
	RecipientsPerHour *int `json:"recipientsPerHour"`
}

func accountFrom(a store.Account) account {
	out := account{a.ID, a.Address.String(), texts(a.Aliases), a.Name, a.Used, nil, a.HasPassword, a.Suspended,
		!a.NoReceiving, !a.NoSending, !a.NoReading, a.CreatedAt, a.FromDirectory, nil, a.SendsAs, a.RecipientsPerHour}
	if out.SendsAs == nil {
		out.SendsAs = []string{}
	}
	if a.Quota != 0 {
		out.QuotaBytes = &a.Quota
	}
	if !a.GoneSince.IsZero() {
		out.GoneSince = &a.GoneSince
	}
	return out
}

func texts(list []address.Address) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.String()
	}
	return out
}

func (h *handler) listAccounts(r *http.Request) (answer, error) {
	limit, err := limitOf(r, maxPage)
	if err != nil {
		return answer{}, err
	}
	name, err := domainWanted(r)
	if err != nil {
		return answer{}, err
	}
	after, err := afterOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.Accounts(r.Context(), name, after, limit+1)
	if err != nil {
		return answer{}, err
	}
	out := struct {
		Accounts []account `json:"accounts"`
		Next     *string   `json:"next"`
	}{Accounts: []account{}}
	if len(list) > limit {
		list = list[:limit]
		out.Next = new(strconv.FormatUint(list[limit-1].ID, 10))
	}
	for _, a := range list {
		out.Accounts = append(out.Accounts, accountFrom(a))
	}
	return answer{http.StatusOK, out}, nil
}

// domainWanted gives the domain a list is limited to, or nothing.
func domainWanted(r *http.Request) (string, error) {
	name := r.URL.Query().Get("domain")
	if name == "" {
		return "", nil
	}
	return parseDomain(name)
}

func (h *handler) addAccount(r *http.Request) (answer, error) {
	var in struct {
		Address, Name string
		Aliases       []string
		Password      *string
		PasswordHash  *string
		QuotaBytes    *int64
	}
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	a := store.NewAccount{Name: in.Name}
	var err error
	if a.Address, err = parseAddress(in.Address); err != nil {
		return answer{}, err
	}
	for _, text := range in.Aliases {
		alias, err := parseAddress(text)
		if err != nil {
			return answer{}, err
		}
		a.Aliases = append(a.Aliases, alias)
	}
	if err := checkName(in.Name); err != nil {
		return answer{}, err
	}
	if a.Quota, err = quota(in.QuotaBytes); err != nil {
		return answer{}, err
	}
	if a.PasswordHash, err = hashOf(in.Password, in.PasswordHash); err != nil {
		return answer{}, err
	}
	if _, err := h.Store.AddAccount(r.Context(), a); err != nil {
		return answer{}, err
	}
	return h.account(r.Context(), a.Address, http.StatusCreated)
}

// not turns a switch around, and leaves it nil when it is.
func not(b *bool) *bool {
	if b == nil {
		return nil
	}
	n := !*b
	return &n
}

func checkName(name string) error {
	if utf8.RuneCountInString(name) > 255 {
		return invalid("the name has more than 255 characters")
	}
	return nil
}

// SendsAs reads the domains an account can send every address of: * for all of them.
func SendsAs(list []string) ([]string, error) {
	if len(list) > maxSendsAs {
		return nil, invalid("sendsAs has more than %d domains", maxSendsAs)
	}
	out := make([]string, 0, len(list))
	for _, text := range list {
		if text == store.AnyDomain {
			out = append(out, text)
			continue
		}
		name, err := parseDomain(text)
		if err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, nil
}

// maxSendsAs is the most domains in sendsAs; * is all of them.
const maxSendsAs = 10_000

// recipientsPerHour gives the number that the store has for a limit: null is what the server says.
func recipientsPerHour(n *int) (int, error) {
	if n == nil {
		return store.DefaultLimit, nil
	}
	if *n < 0 || *n > 1_000_000_000 {
		return 0, invalid("recipientsPerHour is from 0 (no limit) to 1000000000, or null for what the server says")
	}
	return *n, nil
}

// quota gives the number that the store has for a quota: 0 is no limit there, and here that is
// null, so that nobody takes 0 for nothing at all.
func quota(bytes *int64) (int64, error) {
	if bytes == nil {
		return 0, nil
	}
	if *bytes < 1 {
		return 0, invalid("quotaBytes is at least 1, or null for no limit")
	}
	return *bytes, nil
}

// hashOf gives the hash of a password, or the one of another mail server, which is empty for
// none.
func hashOf(pw, imported *string) (string, error) {
	if imported != nil {
		if pw != nil {
			return "", invalid("password and passwordHash: one of them is enough")
		}
		h, err := password.Imported(*imported)
		if err != nil {
			return "", invalid("passwordHash: %v", err)
		}
		return h, nil
	}
	if pw == nil {
		return "", nil
	}
	if err := password.Check(*pw); err != nil {
		return "", invalid("%v", err)
	}
	return password.Hash(*pw), nil
}

func (h *handler) account(ctx context.Context, a address.Address, status int) (answer, error) {
	found, err := h.Store.Account(ctx, a)
	return answer{status, accountFrom(found)}, err
}

func (h *handler) showAccount(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	return h.account(r.Context(), a, http.StatusOK)
}

func (h *handler) changeAccount(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	var in struct {
		Name         *string
		Password     maybe[string]
		PasswordHash *string
		QuotaBytes   maybe[int64]
		Suspended    *bool
		Receiving    *bool
		Sending      *bool
		Reading      *bool
		SendsAs      *[]string
		// RecipientsPerHour is null for what the server says.
		RecipientsPerHour maybe[int]
	}
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	u := store.AccountUpdate{Name: in.Name, Suspended: in.Suspended, NoReceiving: not(in.Receiving), NoSending: not(in.Sending), NoReading: not(in.Reading)}
	if in.SendsAs != nil {
		domains, err := SendsAs(*in.SendsAs)
		if err != nil {
			return answer{}, err
		}
		u.SendsAs = &domains
	}
	if in.RecipientsPerHour.set {
		n, err := recipientsPerHour(in.RecipientsPerHour.value)
		if err != nil {
			return answer{}, err
		}
		u.RecipientsPerHour = &n
	}
	if in.Name != nil {
		if err := checkName(*in.Name); err != nil {
			return answer{}, err
		}
	}
	if in.QuotaBytes.set {
		n, err := quota(in.QuotaBytes.value)
		if err != nil {
			return answer{}, err
		}
		u.Quota = &n
	}
	if in.Password.set || in.PasswordHash != nil {
		text, err := hashOf(in.Password.value, in.PasswordHash)
		if err != nil {
			return answer{}, err
		}
		u.PasswordHash = &text
	}
	found, err := h.Store.Account(r.Context(), a)
	if err != nil {
		return answer{}, err
	}
	if has := h.Directory; has != nil && found.FromDirectory {
		for _, f := range []struct {
			name     string
			set, has bool
		}{
			{"name", in.Name != nil, has.Name},
			{"password", in.Password.set || in.PasswordHash != nil, has.Password},
			{"quotaBytes", in.QuotaBytes.set, has.Quota},
			{"suspended", in.Suspended != nil, has.Suspended},
			{"receiving", in.Receiving != nil, has.NoReceiving},
			{"sending", in.Sending != nil, has.NoSending},
			{"reading", in.Reading != nil, has.NoReading},
		} {
			if f.set && f.has {
				return answer{}, fromDirectory("the " + f.name + " of " + found.Address.String())
			}
		}
	}
	if err := h.Store.UpdateAccount(r.Context(), found.ID, u); err != nil {
		return answer{}, err
	}
	return h.account(r.Context(), a, http.StatusOK)
}

func (h *handler) removeAccount(r *http.Request) (answer, error) {
	found, err := h.byFirstAddress(r)
	if err != nil {
		return answer{}, err
	}
	if h.Directory != nil && found.FromDirectory {
		return answer{}, fromDirectory(found.Address.String())
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveAccount(r.Context(), found.ID)
}

// byFirstAddress gives the account in the path, which has to be named by its first address.
func (h *handler) byFirstAddress(r *http.Request) (store.Account, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return store.Account{}, err
	}
	found, err := h.Store.Account(r.Context(), a)
	if err == nil && found.Address != a {
		// Who wants to be rid of an alias must not lose the mailbox.
		err = &problem{http.StatusConflict, "alias", a.String() + " is an alias of the account " + found.Address.String()}
	}
	return found, err
}

func (h *handler) addAlias(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	var in struct{ Address string }
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	alias, err := parseAddress(in.Address)
	if err != nil {
		return answer{}, err
	}
	found, err := h.Store.Account(r.Context(), a)
	if err != nil {
		return answer{}, err
	}
	if err := h.Store.AddAddress(r.Context(), found.ID, alias); err != nil {
		return answer{}, err
	}
	return h.account(r.Context(), a, http.StatusCreated)
}

func (h *handler) removeAlias(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	alias, err := parseAddress(r.PathValue("alias"))
	if err != nil {
		return answer{}, err
	}
	found, err := h.Store.Account(r.Context(), a)
	if err != nil {
		return answer{}, err
	}
	if err := h.addressFromDirectory(r.Context(), alias, true); err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveAddress(r.Context(), found.ID, alias)
}

// addressFromDirectory refuses a change of an address that comes from the directory: always, or
// only when the directory has the forwards.
func (h *handler) addressFromDirectory(ctx context.Context, a address.Address, always bool) error {
	if h.Directory == nil || !always && !h.Directory.Forwards && !h.Directory.Aliases {
		return nil
	}
	if from, err := h.Store.AddressFromDirectory(ctx, a); err != nil || !from {
		return err
	}
	if always {
		return fromDirectory(a.String())
	}
	return fromDirectory("where " + a.String() + " forwards to")
}

type forwards struct {
	Address string   `json:"address"`
	To      []string `json:"to"`
	// Keep: the account that has the address gets the mail too.
	Keep bool `json:"keep"`
}

func (h *handler) listForwards(r *http.Request) (answer, error) {
	name, err := domainWanted(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.Forwards(r.Context(), name)
	if err != nil {
		return answer{}, err
	}
	out := []forwards{}
	for _, f := range list {
		out = append(out, forwards{f.Address.String(), texts(f.To), f.Keep})
	}
	return answer{http.StatusOK, map[string][]forwards{"forwards": out}}, nil
}

func (h *handler) showForwards(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	f, err := h.Store.Forwarding(r.Context(), a)
	return answer{http.StatusOK, forwards{a.String(), texts(f.To), f.Keep}}, err
}

func (h *handler) setForwards(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	var in struct {
		To   []string
		Keep *bool
	}
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if err := h.addressFromDirectory(r.Context(), a, false); err != nil {
		return answer{}, err
	}
	var to []address.Address
	for _, text := range in.To {
		one, err := address.ParseRemote(text)
		if err != nil {
			return answer{}, invalid("%v", err)
		}
		to = append(to, one)
	}
	if err := h.Store.SetForwards(r.Context(), a, to, in.Keep); err != nil {
		return answer{}, err
	}
	return h.showForwards(r)
}

func (h *handler) removeForwards(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	if err := h.addressFromDirectory(r.Context(), a, false); err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveForwards(r.Context(), a)
}
