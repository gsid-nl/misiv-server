// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/store"
)

type domain struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	Accounts  int       `json:"accounts"`
	Addresses int       `json:"addresses"`
	UsedBytes int64     `json:"usedBytes"`
	// CatchAll is the account that gets the mail for addresses that do not exist.
	CatchAll *string `json:"catchAll"`
	// FromDirectory: it comes from the directory (MISIV_DIRECTORY_URL).
	FromDirectory bool `json:"fromDirectory"`
	// AliasOf is the domain it is an alias of: x@ this one is x@ that one, unless this one has x.
	AliasOf *string `json:"aliasOf"`
}

func domainFrom(d store.Domain) domain {
	return domain{d.Name, d.CreatedAt, d.Accounts, d.Addresses, d.Used, optional(d.CatchAll), d.FromDirectory, optional(d.AliasOf)}
}

// fromDirectory tells whether a domain comes from the directory, and so is not changed here.
func (h *handler) domainFromDirectory(ctx context.Context, name string) (bool, error) {
	if h.Directory == nil {
		return false, nil
	}
	d, err := h.Store.Domain(ctx, name)
	return d.FromDirectory, err
}

func (h *handler) listDomains(r *http.Request) (answer, error) {
	limit, err := limitOf(r, maxPage)
	if err != nil {
		return answer{}, err
	}
	// One more than wanted tells whether there are more.
	list, err := h.Store.Domains(r.Context(), r.URL.Query().Get("after"), limit+1)
	if err != nil {
		return answer{}, err
	}
	out := struct {
		Domains []domain `json:"domains"`
		Next    *string  `json:"next"`
	}{Domains: []domain{}}
	if len(list) > limit {
		list = list[:limit]
		out.Next = &list[limit-1].Name
	}
	for _, d := range list {
		out.Domains = append(out.Domains, domainFrom(d))
	}
	return answer{http.StatusOK, out}, nil
}

// AddDomain adds a domain to a server, with new keys to sign its mail, or without them when the
// server has a platform key (MISIV_DKIM_KEY).
func AddDomain(ctx context.Context, s *store.Store, name string) error {
	if _, ok := s.PlatformKey(name); ok {
		return s.AddDomain(ctx, name)
	}
	keys, err := arc.GenerateKeys(name, time.Now())
	if err != nil {
		return err
	}
	return s.AddDomain(ctx, name, keys...)
}

func (h *handler) addDomain(r *http.Request) (answer, error) {
	var in struct{ Name, AliasOf string }
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	name, err := parseDomain(in.Name)
	if err != nil {
		return answer{}, err
	}
	if h.Directory != nil && h.Directory.Domains {
		return answer{}, fromDirectory("the list of domains")
	}
	var to string
	if in.AliasOf != "" {
		if to, err = parseDomain(in.AliasOf); err != nil {
			return answer{}, err
		}
		// Before the domain is there, so that a wrong one does not leave it behind.
		if d, err := h.Store.Domain(r.Context(), to); err != nil {
			return answer{}, err
		} else if d.AliasOf != "" || to == name {
			return answer{}, fmt.Errorf("domain %s: %w: %s is an alias itself", name, store.ErrAliasDomain, to)
		}
	}
	if err := AddDomain(r.Context(), h.Store, name); err != nil {
		return answer{}, err
	}
	if to != "" {
		if err := h.Store.SetAliasDomain(r.Context(), name, to); err != nil {
			return answer{}, err
		}
	}
	return h.domain(r.Context(), name, http.StatusCreated)
}

func (h *handler) showDomain(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	return h.domain(r.Context(), name, http.StatusOK)
}

func (h *handler) domain(ctx context.Context, name string, status int) (answer, error) {
	d, err := h.Store.Domain(ctx, name)
	return answer{status, domainFrom(d)}, err
}

func (h *handler) changeDomain(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	var in struct{ CatchAll, AliasOf maybe[string] }
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if (in.CatchAll.set || in.AliasOf.set) && h.Directory != nil && h.Directory.Aliases {
		if from, err := h.domainFromDirectory(r.Context(), name); err != nil || from {
			what := "the catch-all of " + name
			if !in.CatchAll.set {
				what = "what " + name + " is an alias of"
			}
			return answer{}, errors.Join(err, fromDirectory(what))
		}
	}
	if in.AliasOf.set {
		to := ""
		if in.AliasOf.value != nil {
			if to, err = parseDomain(*in.AliasOf.value); err != nil {
				return answer{}, err
			}
		}
		if err := h.Store.SetAliasDomain(r.Context(), name, to); err != nil {
			return answer{}, err
		}
	}
	if in.CatchAll.set {
		to := ""
		if in.CatchAll.value != nil {
			if to = *in.CatchAll.value; to == "" {
				return answer{}, invalid("catchAll is the address of an account, or null for none")
			}
		}
		if err := SetCatchAll(r.Context(), h.Store, name, to); err != nil {
			return answer{}, err
		}
	}
	return h.domain(r.Context(), name, http.StatusOK)
}

// SetCatchAll gives the mail for addresses that a domain does not have to the account with an
// address, or to nobody when that is empty.
func SetCatchAll(ctx context.Context, s *store.Store, domain, to string) error {
	var account uint64
	if to != "" {
		a, err := parseAddress(to)
		if err != nil {
			return err
		}
		if account, err = s.FindAccount(ctx, a); err != nil {
			return fmt.Errorf("account %s: %w", a, err)
		}
	}
	return s.SetCatchAll(ctx, domain, account)
}

func (h *handler) removeDomain(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	if from, err := h.domainFromDirectory(r.Context(), name); err != nil || from {
		return answer{}, errors.Join(err, fromDirectory(name))
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveDomain(r.Context(), name)
}

func (h *handler) listRecords(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := Records(r.Context(), h.Store, h.Hostname, name)
	return answer{http.StatusOK, map[string][]Record{"records": list}}, err
}

type key struct {
	Selector  string    `json:"selector"`
	Algorithm string    `json:"algorithm"`
	Signs     bool      `json:"signs"`
	CreatedAt time.Time `json:"createdAt"`
	Record    Record    `json:"record"`
}

func (h *handler) listKeys(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.keys(r.Context(), name)
	return answer{http.StatusOK, map[string][]key{"keys": list}}, err
}

func (h *handler) keys(ctx context.Context, name string) ([]key, error) {
	list, err := h.Store.AllDKIMKeys(ctx, name)
	if err != nil {
		return nil, err
	}
	out := []key{}
	for _, k := range list {
		record, err := keyRecord(k.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, key{k.Selector, k.Algorithm(), k.Signs, k.CreatedAt, record})
	}
	return out, nil
}

// oneKey answers with one key.
func (h *handler) oneKey(ctx context.Context, name, selector string, status int) (answer, error) {
	list, err := h.keys(ctx, name)
	if err != nil {
		return answer{}, err
	}
	i := slices.IndexFunc(list, func(k key) bool { return k.Selector == selector })
	if i < 0 {
		return answer{}, store.ErrNotFound
	}
	return answer{status, list[i]}, nil
}

func (h *handler) addKey(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	var in struct {
		Algorithm, Selector, PrivateKey string
		Signs                           bool
	}
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if (in.Algorithm == "") == (in.PrivateKey == "") {
		return answer{}, invalid("give an algorithm for a new key, or the privateKey of one that exists")
	}
	var k arc.Key
	if in.PrivateKey != "" {
		if in.Selector == "" {
			return answer{}, invalid("a key that exists needs its selector")
		}
		k, err = arc.ReadKey(name, in.Selector, in.PrivateKey)
	} else {
		k, err = arc.NewKey(name, in.Selector, in.Algorithm, time.Now())
	}
	if err != nil {
		return answer{}, invalid("%v", err)
	}
	if err := h.Store.AddDKIMKey(r.Context(), k, in.Signs); err != nil {
		return answer{}, err
	}
	return h.oneKey(r.Context(), name, k.Selector, http.StatusCreated)
}

func (h *handler) changeKey(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	var in struct{ Signs *bool }
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	selector := r.PathValue("selector")
	if in.Signs != nil {
		if err := h.Store.SetDKIMKeySigns(r.Context(), name, selector, *in.Signs); err != nil {
			return answer{}, err
		}
	}
	return h.oneKey(r.Context(), name, selector, http.StatusOK)
}

func (h *handler) removeKey(r *http.Request) (answer, error) {
	name, err := domainOf(r)
	if err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveDKIMKey(r.Context(), name, r.PathValue("selector"))
}
