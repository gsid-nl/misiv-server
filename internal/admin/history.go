// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// historyPage is how many messages of the spam history one answer has, unless it asks for
	// another number, and maxHistoryPage the most it can ask for.
	historyPage    = 100
	maxHistoryPage = 500
)

// historyOutcomes are the outcomes that the spam history can be filtered on.
var historyOutcomes = []string{"inbox", "junk", "refused", "deferred"}

type historyTo struct {
	Address string   `json:"address"`
	Outcome string   `json:"outcome"`
	Score   *float64 `json:"score"`
}

type historyEntry struct {
	ID           uint64      `json:"id"`
	At           time.Time   `json:"at"`
	LogID        *string     `json:"logId"`
	IP           string      `json:"ip"`
	Helo         string      `json:"helo"`
	Host         *string     `json:"host"`
	TLS          *string     `json:"tls"`
	MailFrom     string      `json:"mailFrom"`
	Author       *string     `json:"author"`
	AuthorName   *string     `json:"authorName"`
	Subject      *string     `json:"subject"`
	MessageID    *string     `json:"messageId"`
	Size         int64       `json:"size"`
	SPF          *string     `json:"spf"`
	DKIM         []string    `json:"dkim"`
	DMARC        *string     `json:"dmarc"`
	ARC          *string     `json:"arc"`
	Outcome      string      `json:"outcome"`
	Reasons      []string    `json:"reasons"`
	Filter       *string     `json:"filter"`
	Young        *string     `json:"young"`
	Forwarded    []string    `json:"forwarded"`
	Milliseconds int64       `json:"milliseconds"`
	To           []historyTo `json:"to"`
}

func historyEntryOf(h store.SpamHistory) historyEntry {
	out := historyEntry{
		ID: h.ID, At: h.At.UTC(), LogID: optional(h.LogID), IP: h.IP, Helo: h.Helo, Host: optional(h.Host), TLS: optional(h.TLS), MailFrom: h.MailFrom,
		Author: optional(h.Author), AuthorName: optional(h.AuthorName), Subject: optional(h.Subject), MessageID: optional(h.MessageID), Size: h.Size,
		SPF: optional(h.SPF), DKIM: h.DKIM, DMARC: optional(h.DMARC), ARC: optional(h.ARC), Outcome: h.Outcome, Reasons: h.Reasons,
		Filter: optional(h.Filter), Young: optional(h.Young), Forwarded: h.Forwarded, Milliseconds: h.Duration.Milliseconds(),
		To: make([]historyTo, len(h.To)),
	}
	for i, t := range h.To {
		out.To[i] = historyTo{t.Address, t.Outcome, t.Score}
	}
	return out
}

// spamHistory gives what smtp-in judged of the messages that came in, the newest first: of a
// domain here, a server (ip), a sender domain (sender) or an outcome, or with a text (q) in the
// subject, the sender, From or the Message-ID. before goes on from the last of a page, which is
// next. counts are the numbers of each outcome of the same messages, whatever the outcome.
func (h *handler) spamHistory(r *http.Request) (answer, error) {
	q := r.URL.Query()
	var f store.SpamHistoryFilter
	var err error
	if text := q.Get("domain"); text != "" {
		if f.Domain, err = parseDomain(text); err != nil {
			return answer{}, err
		}
		if _, err := h.Store.Domain(r.Context(), f.Domain); err != nil {
			return answer{}, err
		}
	}
	if text := q.Get("ip"); text != "" {
		ip, err := netip.ParseAddr(text)
		if err != nil {
			return answer{}, invalid("ip is an IP address, such as 192.0.2.1")
		}
		f.IP = ip.Unmap().String()
	}
	if text := q.Get("sender"); text != "" {
		if f.Sender, err = parseDomain(text); err != nil {
			return answer{}, err
		}
	}
	if f.Outcome = q.Get("outcome"); f.Outcome != "" && !slices.Contains(historyOutcomes, f.Outcome) {
		return answer{}, invalid("outcome is inbox, junk, refused or deferred")
	}
	if f.Search = q.Get("q"); len(f.Search) > 200 {
		return answer{}, invalid("q is at most 200 bytes")
	}
	if text := q.Get("before"); text != "" {
		if f.Before, err = strconv.ParseUint(text, 10, 64); err != nil || f.Before == 0 {
			return answer{}, invalid("before is the id of a message in the spam history")
		}
	}
	limit := historyPage
	if text := q.Get("limit"); text != "" {
		if limit, err = strconv.Atoi(text); err != nil || limit < 1 || limit > maxHistoryPage {
			return answer{}, invalid("limit is a number from 1 to %d", maxHistoryPage)
		}
	}
	list, err := h.Store.SpamHistoryList(r.Context(), f, limit+1)
	if err != nil {
		return answer{}, err
	}
	var next *uint64
	if len(list) > limit {
		list = list[:limit]
		next = &list[limit-1].ID
	}
	counts, err := h.Store.SpamHistoryCounts(r.Context(), f)
	if err != nil {
		return answer{}, err
	}
	for _, o := range historyOutcomes {
		counts[o] += 0
	}
	entries := make([]historyEntry, len(list))
	for i, e := range list {
		entries[i] = historyEntryOf(e)
	}
	return answer{http.StatusOK, map[string]any{
		"domain": optional(f.Domain), "ip": optional(f.IP), "sender": optional(f.Sender), "outcome": optional(f.Outcome), "q": optional(f.Search),
		"counts": counts, "entries": entries, "next": next,
	}}, nil
}

// showSpamHistory gives one message of the spam history.
func (h *handler) showSpamHistory(r *http.Request) (answer, error) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		return answer{}, store.ErrNotFound
	}
	e, err := h.Store.SpamHistoryEntry(r.Context(), id)
	if err != nil {
		return answer{}, err
	}
	return answer{http.StatusOK, historyEntryOf(e)}, nil
}
