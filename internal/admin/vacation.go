// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"errors"
	"net/http"
	"time"

	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// vacation is the answer for those who write to an account while it is away, as JMAP has it
// (RFC 8621, 8).
type vacation struct {
	Enabled  bool       `json:"enabled"`
	FromDate *time.Time `json:"fromDate"`
	ToDate   *time.Time `json:"toDate"`
	Subject  *string    `json:"subject"`
	TextBody *string    `json:"textBody"`
	HTMLBody *string    `json:"htmlBody"`
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func timeOf(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// mailbox gives the account of the address in the path of a request. One that is not here yet is
// asked about in the directory, as a control panel can have made it a moment ago.
func (h *handler) mailbox(r *http.Request) (uint64, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return 0, err
	}
	account, err := h.Store.FindAccount(r.Context(), a)
	if errors.Is(err, store.ErrNotFound) && h.Store.Refresh(r.Context(), a) {
		account, err = h.Store.FindAccount(r.Context(), a)
	}
	return account, err
}

func (h *handler) showVacation(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	v, err := h.Store.Vacation(r.Context(), account)
	return answer{http.StatusOK, vacation{v.Enabled, optionalTime(v.From), optionalTime(v.To), v.Subject, v.Text, v.HTML}}, err
}

func (h *handler) setVacation(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	var in vacation
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if in.FromDate != nil && in.ToDate != nil && !in.ToDate.After(*in.FromDate) {
		return answer{}, invalid("toDate is not after fromDate")
	}
	v := store.Vacation{Enabled: in.Enabled, From: timeOf(in.FromDate), To: timeOf(in.ToDate), Subject: in.Subject, Text: in.TextBody, HTML: in.HTMLBody}
	if err := h.Store.SetVacation(r.Context(), account, v); err != nil {
		return answer{}, err
	}
	return h.showVacation(r)
}

func (h *handler) removeVacation(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	return answer{status: http.StatusNoContent}, h.Store.SetVacation(r.Context(), account, store.Vacation{})
}

type sieveScript struct {
	Name    string  `json:"name"`
	Active  bool    `json:"active"`
	Content *string `json:"content,omitempty"`
}

func (h *handler) listSieve(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.SieveScripts(r.Context(), account)
	scripts := make([]sieveScript, 0, len(list))
	for _, sc := range list {
		scripts = append(scripts, sieveScript{Name: sc.Name, Active: sc.Active})
	}
	return answer{http.StatusOK, map[string]any{"scripts": scripts}}, err
}

func (h *handler) showSieve(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	sc, err := h.Store.SieveScriptNamed(r.Context(), account, r.PathValue("name"))
	content := string(sc.Content)
	return answer{http.StatusOK, sieveScript{sc.Name, sc.Active, &content}}, err
}

func (h *handler) setSieve(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	var in struct {
		Content string
		Active  *bool
	}
	if err := read(r, &in); err != nil {
		return answer{}, err
	}
	if _, err := sieve.Compile(in.Content, nil); err != nil {
		return answer{}, invalid("the script: %v", err)
	}
	ctx, name := r.Context(), r.PathValue("name")
	id, err := h.Store.AddSieveScript(ctx, account, name, []byte(in.Content))
	status := http.StatusCreated
	if errors.Is(err, store.ErrExists) {
		var old store.SieveScript
		if old, err = h.Store.SieveScriptNamed(ctx, account, name); err == nil {
			id, status = old.ID, http.StatusOK
			err = h.Store.UpdateSieveScript(ctx, account, id, "", []byte(in.Content))
		}
	}
	if err != nil {
		return answer{}, err
	}
	if in.Active != nil {
		sc, err := h.Store.SieveScript(ctx, account, id)
		if err != nil {
			return answer{}, err
		}
		switch {
		case *in.Active && !sc.Active:
			err = h.Store.ActivateSieveScript(ctx, account, id)
		case !*in.Active && sc.Active:
			err = h.Store.ActivateSieveScript(ctx, account, 0)
		}
		if err != nil {
			return answer{}, err
		}
	}
	a, err := h.showSieve(r)
	a.status = status
	return a, err
}

func (h *handler) removeSieve(r *http.Request) (answer, error) {
	account, err := h.mailbox(r)
	if err != nil {
		return answer{}, err
	}
	ctx := r.Context()
	sc, err := h.Store.SieveScriptNamed(ctx, account, r.PathValue("name"))
	if err != nil {
		return answer{}, err
	}
	if sc.Active {
		if err := h.Store.ActivateSieveScript(ctx, account, 0); err != nil {
			return answer{}, err
		}
	}
	return answer{status: http.StatusNoContent}, h.Store.DestroySieveScript(ctx, account, sc.ID)
}
