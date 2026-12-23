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
	f, err := h.historyFilter(r)
	if err != nil {
		return answer{}, err
	}
	q := r.URL.Query()
	if f.Outcome = q.Get("outcome"); f.Outcome != "" && !slices.Contains(historyOutcomes, f.Outcome) {
		return answer{}, invalid("outcome is inbox, junk, refused or deferred")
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

// historyFilter gives the filter of a request on the spam history: domain, ip, sender and q.
func (h *handler) historyFilter(r *http.Request) (store.SpamHistoryFilter, error) {
	q := r.URL.Query()
	var f store.SpamHistoryFilter
	var err error
	if text := q.Get("domain"); text != "" {
		if f.Domain, err = parseDomain(text); err != nil {
			return f, err
		}
		if _, err := h.Store.Domain(r.Context(), f.Domain); err != nil {
			return f, err
		}
	}
	if text := q.Get("ip"); text != "" {
		ip, err := netip.ParseAddr(text)
		if err != nil {
			return f, invalid("ip is an IP address, such as 192.0.2.1")
		}
		f.IP = ip.Unmap().String()
	}
	if text := q.Get("sender"); text != "" {
		if f.Sender, err = parseDomain(text); err != nil {
			return f, err
		}
	}
	if f.Search = q.Get("q"); len(f.Search) > 200 {
		return f, invalid("q is at most 200 bytes")
	}
	return f, nil
}

// mostSteps is how many parts the time of the throughput has at most.
const mostSteps = 1500

// spamThroughput counts the messages of the spam history per outcome in each step (in seconds, a
// whole number of minutes) from from up to to: by default every 10 minutes of the last 24 hours.
// It takes the filters of spamHistory, but for the outcome.
func (h *handler) spamThroughput(r *http.Request) (answer, error) {
	f, err := h.historyFilter(r)
	if err != nil {
		return answer{}, err
	}
	q := r.URL.Query()
	step := 600
	if text := q.Get("step"); text != "" {
		if step, err = strconv.Atoi(text); err != nil || step < 60 || step%60 != 0 || step > 86400 {
			return answer{}, invalid("step is a number of seconds: a whole number of minutes, at most a day")
		}
	}
	size := time.Duration(step) * time.Second
	to := time.Now().UTC()
	if text := q.Get("to"); text != "" {
		if to, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("to is a time, such as 2026-12-31T12:00:00Z")
		}
	}
	from := to.Add(-24 * time.Hour)
	if text := q.Get("from"); text != "" {
		if from, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("from is a time, such as 2026-12-31T12:00:00Z")
		}
	}
	// Whole steps, of which the last has to.
	from, to = from.UTC().Truncate(size), to.UTC().Truncate(size).Add(size)
	n := int(to.Sub(from) / size)
	if n < 1 || n > mostSteps {
		return answer{}, invalid("from is before to, and at most %d steps before it", mostSteps)
	}
	minutes, err := h.Store.SpamHistoryMinutes(r.Context(), f, from, to)
	if err != nil {
		return answer{}, err
	}
	outcomes := map[string][]int64{}
	for _, o := range historyOutcomes {
		outcomes[o] = make([]int64, n)
	}
	for _, m := range minutes {
		i := int(m.Minute.Sub(from) / size)
		if list, ok := outcomes[m.Outcome]; ok && i >= 0 && i < n {
			list[i] += m.Count
		}
	}
	return answer{http.StatusOK, map[string]any{
		"from": from, "to": to, "step": step, "domain": optional(f.Domain), "ip": optional(f.IP), "sender": optional(f.Sender), "q": optional(f.Search),
		"outcomes": outcomes,
	}}, nil
}

// mostTop is how many servers, senders and domains the status of the spam history has.
const mostTop = 25

// spamStatus tells of the spam history from from up to to, by default the last 24 hours: how many
// messages had each outcome, and the servers, sender domains and domains here with the most, with
// the filters of spamHistory but the outcome.
func (h *handler) spamStatus(r *http.Request) (answer, error) {
	f, err := h.historyFilter(r)
	if err != nil {
		return answer{}, err
	}
	q := r.URL.Query()
	f.Until = time.Now().UTC()
	if text := q.Get("to"); text != "" {
		if f.Until, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("to is a time, such as 2026-12-31T12:00:00Z")
		}
	}
	f.Since = f.Until.Add(-24 * time.Hour)
	if text := q.Get("from"); text != "" {
		if f.Since, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("from is a time, such as 2026-12-31T12:00:00Z")
		}
	}
	if !f.Since.Before(f.Until) {
		return answer{}, invalid("from is before to")
	}
	counts, err := h.Store.SpamHistoryCounts(r.Context(), f)
	if err != nil {
		return answer{}, err
	}
	for _, o := range historyOutcomes {
		counts[o] += 0
	}
	type top struct {
		Value  string           `json:"value"`
		Host   *string          `json:"host,omitempty"`
		Total  int64            `json:"total"`
		Counts map[string]int64 `json:"counts"`
	}
	out := map[string]any{"from": f.Since.UTC(), "to": f.Until.UTC(), "domain": optional(f.Domain), "ip": optional(f.IP), "sender": optional(f.Sender),
		"q": optional(f.Search), "counts": counts}
	for _, g := range []struct{ name, by string }{{"servers", "ip"}, {"senders", "sender"}, {"domains", "domain"}} {
		list, err := h.Store.SpamHistoryTops(r.Context(), f, g.by, mostTop)
		if err != nil {
			return answer{}, err
		}
		tops := make([]top, len(list))
		for i, t := range list {
			tops[i] = top{Value: t.Value, Total: t.Total, Counts: t.Counts}
			if g.by == "ip" {
				tops[i].Host = optional(t.Host)
			}
		}
		out[g.name] = tops
	}
	return answer{http.StatusOK, out}, nil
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
