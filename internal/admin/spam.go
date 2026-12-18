// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"net/http"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func (h *handler) showDomainSpam(r *http.Request) (answer, error) {
	domain, err := parseDomain(r.PathValue("domain"))
	if err != nil {
		return answer{}, err
	}
	p, err := h.Store.DomainSpamPolicy(r.Context(), domain)
	return answer{http.StatusOK, p}, err
}

func (h *handler) setDomainSpam(r *http.Request) (answer, error) {
	domain, err := parseDomain(r.PathValue("domain"))
	if err != nil {
		return answer{}, err
	}
	var p store.SpamPolicy
	if err := read(r, &p); err != nil {
		return answer{}, err
	}
	if err := h.Store.SetDomainSpamPolicy(r.Context(), domain, p); err != nil {
		return answer{}, err
	}
	return h.showDomainSpam(r)
}

func (h *handler) removeDomainSpam(r *http.Request) (answer, error) {
	domain, err := parseDomain(r.PathValue("domain"))
	if err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveDomainSpamPolicy(r.Context(), domain)
}

// spamAccount gives the account of the address in the path of a request.
func (h *handler) spamAccount(r *http.Request) (uint64, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return 0, err
	}
	return h.Store.FindAccount(r.Context(), a)
}

func (h *handler) showAccountSpam(r *http.Request) (answer, error) {
	account, err := h.spamAccount(r)
	if err != nil {
		return answer{}, err
	}
	p, err := h.Store.AccountSpamPolicy(r.Context(), account)
	return answer{http.StatusOK, p}, err
}

func (h *handler) setAccountSpam(r *http.Request) (answer, error) {
	account, err := h.spamAccount(r)
	if err != nil {
		return answer{}, err
	}
	var p store.SpamPolicy
	if err := read(r, &p); err != nil {
		return answer{}, err
	}
	if err := h.Store.SetAccountSpamPolicy(r.Context(), account, p); err != nil {
		return answer{}, err
	}
	return h.showAccountSpam(r)
}

func (h *handler) removeAccountSpam(r *http.Request) (answer, error) {
	account, err := h.spamAccount(r)
	if err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.RemoveAccountSpamPolicy(r.Context(), account)
}
