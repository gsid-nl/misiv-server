// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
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

// clientGroups are the ways the clients are counted in an answer: a name in the answer, and the
// columns (store.ClientColumns).
var clientGroups = []struct {
	name    string
	columns []string
}{
	{"programs", []string{"program"}},
	{"versions", []string{"program", "version"}},
	{"systems", []string{"os"}},
	{"systemVersions", []string{"os", "os_version"}},
	{"protocols", []string{"protocol"}},
	{"security", []string{"protocol", "security"}},
	{"tlsVersions", []string{"tls_version"}},
	{"ipVersions", []string{"ip_version"}},
}

// clientFields are the names of the columns in an answer.
var clientFields = map[string]string{
	"protocol": "protocol", "program": "program", "version": "version", "os": "os", "os_version": "osVersion",
	"security": "security", "tls_version": "tlsVersion", "ip_version": "ipVersion",
}

// clients counts the accounts that logged in with each program, version, system, protocol and
// encryption, and their logins, over a number of days, for all domains or for one.
func (h *handler) clients(r *http.Request) (answer, error) {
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
	totals, err := h.Store.ClientCounts(r.Context(), domain, from, to)
	if err != nil {
		return answer{}, err
	}
	out := map[string]any{"from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "domain": optional(domain), "accounts": 0, "logins": 0}
	if len(totals) == 1 {
		out["accounts"], out["logins"] = totals[0].Accounts, totals[0].Logins
	}
	for _, g := range clientGroups {
		list, err := h.Store.ClientCounts(r.Context(), domain, from, to, g.columns...)
		if err != nil {
			return answer{}, err
		}
		rows := make([]map[string]any, len(list))
		for i, c := range list {
			row := map[string]any{"accounts": c.Accounts, "logins": c.Logins}
			for j, column := range g.columns {
				row[clientFields[column]] = c.Values[j]
			}
			rows[i] = row
		}
		out[g.name] = rows
	}
	return answer{http.StatusOK, out}, nil
}

// accountClients gives the programs that an account logged in with over a number of days.
func (h *handler) accountClients(r *http.Request) (answer, error) {
	a, err := parseAddress(r.PathValue("address"))
	if err != nil {
		return answer{}, err
	}
	from, to, err := daysOf(r)
	if err != nil {
		return answer{}, err
	}
	account, err := h.Store.FindAccount(r.Context(), a)
	if err != nil {
		return answer{}, err
	}
	list, err := h.Store.AccountClients(r.Context(), account, from, to)
	if err != nil {
		return answer{}, err
	}
	type client struct {
		Protocol   string `json:"protocol"`
		Program    string `json:"program"`
		Version    string `json:"version"`
		OS         string `json:"os"`
		OSVersion  string `json:"osVersion"`
		Security   string `json:"security"`
		TLSVersion string `json:"tlsVersion"`
		IPVersion  int    `json:"ipVersion"`
		FirstDay   string `json:"firstDay"`
		LastDay    string `json:"lastDay"`
		Logins     int64  `json:"logins"`
	}
	out := make([]client, len(list))
	for i, c := range list {
		out[i] = client{c.Protocol, c.Program, c.Version, c.OS, c.OSVersion, c.Security, c.TLSVersion, c.IPVersion,
			c.First.Format(time.DateOnly), c.Last.Format(time.DateOnly), c.Logins}
	}
	return answer{http.StatusOK, map[string]any{"address": a.String(), "from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "clients": out}}, nil
}

// mostBlocked is how many servers and sender domains an answer about blocked mail has at most.
const mostBlocked = 100

// blocked tells what mail was refused or went to Junk as spam over a number of days: per reason,
// per day, and the servers and sender domains that it came from most. It can be only that for a
// domain here, of a server (ip) or of a sender domain (sender).
func (h *handler) blocked(r *http.Request) (answer, error) {
	from, to, err := daysOf(r)
	if err != nil {
		return answer{}, err
	}
	q := r.URL.Query()
	f := store.BlockedFilter{From: from, To: to}
	if text := q.Get("domain"); text != "" {
		if f.ToDomain, err = parseDomain(text); err != nil {
			return answer{}, err
		}
		if _, err := h.Store.Domain(r.Context(), f.ToDomain); err != nil {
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
		if f.FromDomain, err = parseDomain(text); err != nil {
			return answer{}, err
		}
	}
	type count struct {
		Value   string   `json:"value"`
		Count   int64    `json:"count"`
		Reasons []string `json:"reasons"`
	}
	out := map[string]any{"from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "domain": optional(f.ToDomain), "ip": optional(f.IP),
		"sender": optional(f.FromDomain)}
	var total int64
	for _, g := range []struct {
		name, by string
		limit    int
	}{{"reasons", "reason", 0}, {"servers", "ip", mostBlocked}, {"senders", "from_domain", mostBlocked}, {"domains", "to_domain", mostBlocked}} {
		list, err := h.Store.BlockedCounts(r.Context(), f, g.by, g.limit)
		if err != nil {
			return answer{}, err
		}
		counts := make([]count, len(list))
		for i, c := range list {
			counts[i] = count{c.Value, c.Count, c.Reasons}
			if g.by == "reason" {
				total += c.Count
			}
		}
		out[g.name] = counts
	}
	days, err := h.Store.BlockedDays(r.Context(), f)
	if err != nil {
		return answer{}, err
	}
	type day struct {
		Day    string           `json:"day"`
		Counts map[string]int64 `json:"counts"`
	}
	list := make([]day, 0, len(days))
	for d, counts := range days {
		list = append(list, day{d, counts})
	}
	slices.SortFunc(list, func(a, b day) int { return strings.Compare(a.Day, b.Day) })
	out["total"], out["days"] = total, list
	return answer{http.StatusOK, out}, nil
}
