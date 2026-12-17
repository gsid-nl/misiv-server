// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"net/http"
	"time"
)

const (
	// statDays is how many days an answer has when the request does not say, and mostStatDays at
	// most: the server keeps them for 400 days.
	statDays     = 30
	mostStatDays = 400
	// mostStatMinutes is how long a time an answer with minutes covers at most.
	mostStatMinutes = 24 * time.Hour
)

type statDay struct {
	Day    string           `json:"day"`
	Counts map[string]int64 `json:"counts"`
}

// daysOf gives the days that a request asks for: from and to, both included, or the last 30.
func daysOf(r *http.Request) (from, to time.Time, err error) {
	q := r.URL.Query()
	to = time.Now().UTC().Truncate(24 * time.Hour)
	if text := q.Get("to"); text != "" {
		if to, err = time.Parse(time.DateOnly, text); err != nil {
			return from, to, invalid("to is a day, such as 2026-12-31")
		}
	}
	from = to.AddDate(0, 0, 1-statDays)
	if text := q.Get("from"); text != "" {
		if from, err = time.Parse(time.DateOnly, text); err != nil {
			return from, to, invalid("from is a day, such as 2026-12-01")
		}
	}
	if from.After(to) || to.Sub(from) >= mostStatDays*24*time.Hour {
		return from, to, invalid("from comes before to, and at most %d days before it", mostStatDays-1)
	}
	return from, to, nil
}

// statDays gives what was counted on each day, for all domains or for one, and the totals.
func (h *handler) statDays(r *http.Request) (answer, error) {
	from, to, err := daysOf(r)
	if err != nil {
		return answer{}, err
	}
	domain := ""
	if text := r.URL.Query().Get("domain"); text != "" {
		if domain, err = parseDomain(text); err != nil {
			return answer{}, err
		}
		if _, err := h.Store.Domain(r.Context(), domain); err != nil {
			return answer{}, err
		}
	}
	list, err := h.Store.StatDays(r.Context(), domain, from, to)
	if err != nil {
		return answer{}, err
	}
	days, totals := make([]statDay, len(list)), map[string]int64{}
	for i, d := range list {
		days[i] = statDay{d.Day.Format(time.DateOnly), d.Counts}
		for name, n := range d.Counts {
			totals[name] += n
		}
	}
	return answer{http.StatusOK, map[string]any{
		"from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "domain": optional(domain), "totals": totals, "days": days,
	}}, nil
}

// statMinutes gives what was counted in each minute, for all domains together, of the last hour or
// of the time from from until to.
func (h *handler) statMinutes(r *http.Request) (answer, error) {
	q := r.URL.Query()
	to := time.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	var err error
	if text := q.Get("to"); text != "" {
		if to, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("to is a time, such as 2026-12-31T12:00:00Z")
		}
	}
	from := to.Add(-time.Hour)
	if text := q.Get("from"); text != "" {
		if from, err = time.Parse(time.RFC3339, text); err != nil {
			return answer{}, invalid("from is a time, such as 2026-12-31T11:00:00Z")
		}
	}
	if !from.Before(to) || to.Sub(from) > mostStatMinutes {
		return answer{}, invalid("from comes before to, and at most %d hours before it", int(mostStatMinutes.Hours()))
	}
	list, err := h.Store.StatMinutes(r.Context(), from, to)
	if err != nil {
		return answer{}, err
	}
	type statMinute struct {
		Minute time.Time        `json:"minute"`
		Counts map[string]int64 `json:"counts"`
	}
	minutes := make([]statMinute, len(list))
	for i, m := range list {
		minutes[i] = statMinute{m.Minute, m.Counts}
	}
	return answer{http.StatusOK, map[string]any{"from": from.UTC(), "to": to.UTC(), "minutes": minutes}}, nil
}

// statDomains adds up what was counted for each domain over a number of days.
func (h *handler) statDomains(r *http.Request) (answer, error) {
	from, to, err := daysOf(r)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.StatDomains(r.Context(), from, to)
	if err != nil {
		return answer{}, err
	}
	type statDomain struct {
		Domain string           `json:"domain"`
		Counts map[string]int64 `json:"counts"`
	}
	domains := make([]statDomain, len(list))
	for i, d := range list {
		domains[i] = statDomain{d.Domain, d.Counts}
	}
	return answer{http.StatusOK, map[string]any{"from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "domains": domains}}, nil
}
