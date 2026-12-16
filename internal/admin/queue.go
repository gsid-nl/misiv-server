// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxWaiting is how many messages of the queue are in one answer: each can have many recipients.
const maxWaiting = 100

// Queue is told which deliveries have to be tried now. See package queue.
type Queue interface {
	AddEarly(ctx context.Context, due []store.Due) error
}

// waiting is a message that somebody did not get yet.
type waiting struct {
	// ID is the number that the log of the server has for it.
	ID uint64 `json:"id"`
	// Account is null for what the server sends by itself.
	Account *string `json:"account"`
	Sender  string  `json:"sender"`
	// ForwardedFor is the address here that forwards it, or null.
	ForwardedFor *string    `json:"forwardedFor"`
	SizeBytes    int64      `json:"sizeBytes"`
	CreatedAt    time.Time  `json:"createdAt"`
	Deliveries   []delivery `json:"deliveries"`
}

type delivery struct {
	Domain        string      `json:"domain"`
	Attempts      int         `json:"attempts"`
	NextAttemptAt time.Time   `json:"nextAttemptAt"`
	Recipients    []recipient `json:"recipients"`
}

type recipient struct {
	Address string `json:"address"`
	// Reply is the last answer, and Server who gave it; both null before the first attempt.
	Reply  *string `json:"reply"`
	Server *string `json:"server"`
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func waitingFrom(m store.WaitingMessage) waiting {
	out := waiting{m.ID, optional(m.Account), m.Sender, optional(m.ForwardedFor), m.Size, m.CreatedAt, make([]delivery, len(m.Deliveries))}
	for i, d := range m.Deliveries {
		out.Deliveries[i] = delivery{d.Domain, d.Attempts, d.NextAttemptAt, make([]recipient, len(d.Recipients))}
		for j, r := range d.Recipients {
			out.Deliveries[i].Recipients[j] = recipient{r.Address, optional(r.Reply), optional(r.Server)}
		}
	}
	return out
}

// waitingWanted gives which messages a request is about. others are the other words that can be in
// the URL: a mistake in one would be about more messages than somebody wants.
func (h *handler) waitingWanted(r *http.Request, others ...string) (f store.WaitingFilter, err error) {
	for name, values := range r.URL.Query() {
		if name != "account" && name != "domain" && !slices.Contains(others, name) {
			return f, invalid("%s means nothing here", name)
		}
		if len(values) > 1 || values[0] == "" {
			return f, invalid("give one %s", name)
		}
	}
	if f.Domain, err = domainWanted(r); err != nil {
		return f, err
	}
	if text := r.URL.Query().Get("account"); text != "" {
		a, err := parseAddress(text)
		if err != nil {
			return f, err
		}
		if f.Account, err = h.Store.FindAccount(r.Context(), a); err != nil {
			return f, fmt.Errorf("account %s: %w", a, err)
		}
	}
	return f, nil
}

func (h *handler) listWaiting(r *http.Request) (answer, error) {
	f, err := h.waitingWanted(r, "limit", "after")
	if err != nil {
		return answer{}, err
	}
	limit, err := limitOf(r, maxWaiting)
	if err != nil {
		return answer{}, err
	}
	after, err := afterOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.WaitingMessages(r.Context(), f, after, limit+1)
	if err != nil {
		return answer{}, err
	}
	out := struct {
		Messages []waiting `json:"messages"`
		Next     *string   `json:"next"`
	}{Messages: []waiting{}}
	if len(list) > limit {
		list = list[:limit]
		out.Next = new(strconv.FormatUint(list[limit-1].ID, 10))
	}
	for _, m := range list {
		out.Messages = append(out.Messages, waitingFrom(m))
	}
	return answer{http.StatusOK, out}, nil
}

func (h *handler) countWaiting(r *http.Request) (answer, error) {
	messages, accounts, domains, err := h.Store.WaitingTotals(r.Context(), maxWaiting)
	if err != nil {
		return answer{}, err
	}
	type ofAccount struct {
		Account  string    `json:"account"`
		Messages int       `json:"messages"`
		OldestAt time.Time `json:"oldestAt"`
	}
	type ofDomain struct {
		Domain   string    `json:"domain"`
		Messages int       `json:"messages"`
		OldestAt time.Time `json:"oldestAt"`
	}
	byAccount, byDomain := make([]ofAccount, len(accounts)), make([]ofDomain, len(domains))
	for i, t := range accounts {
		byAccount[i] = ofAccount{t.Name, t.Messages, t.Oldest}
	}
	for i, t := range domains {
		byDomain[i] = ofDomain{t.Name, t.Messages, t.Oldest}
	}
	return answer{http.StatusOK, map[string]any{"messages": messages, "accounts": byAccount, "domains": byDomain}}, nil
}

func messageOf(r *http.Request) (uint64, error) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		return 0, invalid("%q is not the number of a message", r.PathValue("id"))
	}
	return id, nil
}

func notWaiting(id uint64) error {
	return fmt.Errorf("message %d is not in the queue: %w", id, store.ErrNotFound)
}

func (h *handler) showWaiting(r *http.Request) (answer, error) {
	id, err := messageOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.WaitingMessages(r.Context(), store.WaitingFilter{ID: id}, 0, 1)
	if err != nil {
		return answer{}, err
	}
	if len(list) == 0 {
		return answer{}, notWaiting(id)
	}
	return answer{http.StatusOK, waitingFrom(list[0])}, nil
}

func (h *handler) removeWaiting(r *http.Request) (answer, error) {
	id, err := messageOf(r)
	if err != nil {
		return answer{}, err
	}
	n, err := h.Store.RemoveWaiting(r.Context(), store.WaitingFilter{ID: id})
	if err == nil && n == 0 {
		err = notWaiting(id)
	}
	return answer{status: http.StatusNoContent}, err
}

// manyWanted is waitingWanted for a change: that needs an account or a domain.
func (h *handler) manyWanted(r *http.Request) (store.WaitingFilter, error) {
	f, err := h.waitingWanted(r)
	if err == nil && f == (store.WaitingFilter{}) {
		err = invalid("say which messages: ?account= or ?domain=, or both")
	}
	return f, err
}

func (h *handler) removeManyWaiting(r *http.Request) (answer, error) {
	f, err := h.manyWanted(r)
	if err != nil {
		return answer{}, err
	}
	n, err := h.Store.RemoveWaiting(r.Context(), f)
	return answer{http.StatusOK, map[string]int{"removed": n}}, err
}

// RetryWaiting has messages tried at once that wait for their next attempt. It gives how many.
func RetryWaiting(ctx context.Context, s *store.Store, queue Queue, f store.WaitingFilter) (int, error) {
	return s.RetryWaiting(ctx, f, func(due []store.Due) error {
		if err := queue.AddEarly(ctx, due); err != nil {
			return fmt.Errorf("LessorMQ does not answer, so it takes a few minutes: %w", err)
		}
		return nil
	})
}

func (h *handler) retry(r *http.Request, f store.WaitingFilter) (int, error) {
	if h.Queue == nil {
		return 0, &problem{http.StatusConflict, "cannot_send", "this server has no LessorMQ, so it does not send"}
	}
	return RetryWaiting(r.Context(), h.Store, h.Queue, f)
}

func (h *handler) retryWaiting(r *http.Request) (answer, error) {
	id, err := messageOf(r)
	if err != nil {
		return answer{}, err
	}
	if _, err := h.retry(r, store.WaitingFilter{ID: id}); err != nil {
		return answer{}, err
	}
	return h.showWaiting(r)
}

func (h *handler) retryManyWaiting(r *http.Request) (answer, error) {
	f, err := h.manyWanted(r)
	if err != nil {
		return answer{}, err
	}
	n, err := h.retry(r, f)
	return answer{http.StatusOK, map[string]int{"retried": n}}, err
}

// ParseWaiting reads which messages of the queue somebody means: the number of one, the address
// of an account, or the domain of the recipients.
func ParseWaiting(ctx context.Context, s *store.Store, text string) (f store.WaitingFilter, err error) {
	if f.ID, err = strconv.ParseUint(text, 10, 64); err == nil && f.ID != 0 {
		return f, nil
	}
	if a, err := address.Parse(text); err == nil {
		if f.Account, err = s.FindAccount(ctx, a); err != nil {
			return f, fmt.Errorf("account %s: %w", a, err)
		}
		return f, nil
	}
	if f.Domain, err = address.Domain(text); err != nil {
		return f, fmt.Errorf("%q is not the number of a message, an address or a domain", text)
	}
	return f, nil
}
