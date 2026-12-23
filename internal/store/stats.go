// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
	"context"
	"slices"
	"time"
)

const (
	// keepStatMinutes and keepStatDays are how long the numbers stay.
	keepStatMinutes = 14 * 24 * time.Hour
	keepStatDays    = 400 * 24 * time.Hour
	statsMax        = 500
)

// Stat is a number of something that happened, such as in.messages (see package stats). Domain
// is the domain here it happened for, or empty for all domains together.
type Stat struct {
	Name   string
	Domain string
	Count  int64
}

// AddStats adds what was counted in a minute: what is for all domains to the minute and to its
// day, and what is for a domain to its day. A domain that is not here is left out.
func (s *Store) AddStats(ctx context.Context, minute time.Time, list []Stat) error {
	minute = minute.UTC().Truncate(time.Minute)
	day := minute.Format(time.DateOnly)
	here, err := s.domainsHere(ctx, list)
	if err != nil {
		return err
	}
	var all, days []Stat
	for _, st := range list {
		switch {
		case st.Count <= 0:
		case st.Domain == "":
			all, days = append(all, st), append(days, st)
		case here[st.Domain]:
			days = append(days, st)
		}
	}
	// In the order of the keys, so two servers that add at the same time do not wait for each
	// other in a circle.
	slices.SortFunc(all, func(a, b Stat) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(days, func(a, b Stat) int { return cmp.Or(cmp.Compare(a.Domain, b.Domain), cmp.Compare(a.Name, b.Name)) })
	for part := range slices.Chunk(all, statsMax) {
		args := make([]any, 0, 3*len(part))
		for _, st := range part {
			args = append(args, minute, st.Name, st.Count)
		}
		if _, err := s.exec(ctx, "INSERT INTO stat_minutes (minute, name, count) VALUES "+marks(len(part), "(?, ?, ?)")+
			s.dialect.OnDuplicate("minute, name", "count = stat_minutes.count + VALUES(count)"), args...); err != nil {
			return err
		}
	}
	for part := range slices.Chunk(days, statsMax) {
		args := make([]any, 0, 4*len(part))
		for _, st := range part {
			args = append(args, day, st.Domain, st.Name, st.Count)
		}
		if _, err := s.exec(ctx, "INSERT INTO stat_days (day, domain, name, count) VALUES "+marks(len(part), "(?, ?, ?, ?)")+
			s.dialect.OnDuplicate("day, domain, name", "count = stat_days.count + VALUES(count)"), args...); err != nil {
			return err
		}
	}
	return nil
}

// domainsHere tells which of the domains in a list are here.
func (s *Store) domainsHere(ctx context.Context, list []Stat) (map[string]bool, error) {
	var names []any
	seen := map[string]bool{}
	for _, st := range list {
		if st.Domain != "" && !seen[st.Domain] {
			seen[st.Domain] = true
			names = append(names, st.Domain)
		}
	}
	here := map[string]bool{}
	for part := range slices.Chunk(names, statsMax) {
		rows, err := s.db.QueryContext(ctx, "SELECT name FROM domains WHERE name IN ("+marks(len(part), "?")+")", part...)
		if err != nil {
			return nil, err
		}
		if err := scanAll(rows, func() error {
			var name string
			err := rows.Scan(&name)
			here[name] = true
			return err
		}); err != nil {
			return nil, err
		}
	}
	return here, nil
}

// StatDay is what was counted on a day.
type StatDay struct {
	Day    time.Time
	Counts map[string]int64
}

// StatDays gives the days from from up to and with to on which something was counted, for a
// domain, or for all of them together when domain is empty.
func (s *Store) StatDays(ctx context.Context, domain string, from, to time.Time) ([]StatDay, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT CAST(day AS CHAR(10)), name, count FROM stat_days WHERE domain = ? AND day BETWEEN ? AND ? ORDER BY day, name",
		domain, from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	var list []StatDay
	err = scanAll(rows, func() error {
		var day, name string
		var count int64
		if err := rows.Scan(&day, &name, &count); err != nil {
			return err
		}
		at, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return err
		}
		if len(list) == 0 || !list[len(list)-1].Day.Equal(at) {
			list = append(list, StatDay{Day: at, Counts: map[string]int64{}})
		}
		list[len(list)-1].Counts[name] = count
		return nil
	})
	return list, err
}

// StatMinute is what was counted in a minute, for all domains together.
type StatMinute struct {
	Minute time.Time
	Counts map[string]int64
}

// StatMinutes gives the minutes from from until to on which something was counted.
func (s *Store) StatMinutes(ctx context.Context, from, to time.Time) ([]StatMinute, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT minute, name, count FROM stat_minutes WHERE minute >= ? AND minute < ? ORDER BY minute, name",
		from.UTC(), to.UTC())
	if err != nil {
		return nil, err
	}
	var list []StatMinute
	err = scanAll(rows, func() error {
		var at time.Time
		var name string
		var count int64
		if err := rows.Scan(&at, &name, &count); err != nil {
			return err
		}
		if len(list) == 0 || !list[len(list)-1].Minute.Equal(at) {
			list = append(list, StatMinute{Minute: at.UTC(), Counts: map[string]int64{}})
		}
		list[len(list)-1].Counts[name] = count
		return nil
	})
	return list, err
}

// StatDomain is what was counted for a domain over a number of days.
type StatDomain struct {
	Domain string
	Counts map[string]int64
}

// StatDomains adds up what was counted for each domain from from up to and with to, in the order
// of their names.
func (s *Store) StatDomains(ctx context.Context, from, to time.Time) ([]StatDomain, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT domain, name, SUM(count) FROM stat_days WHERE domain <> '' AND day BETWEEN ? AND ? GROUP BY domain, name ORDER BY domain, name",
		from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	var list []StatDomain
	err = scanAll(rows, func() error {
		var domain, name string
		var count int64
		if err := rows.Scan(&domain, &name, &count); err != nil {
			return err
		}
		if len(list) == 0 || list[len(list)-1].Domain != domain {
			list = append(list, StatDomain{Domain: domain, Counts: map[string]int64{}})
		}
		list[len(list)-1].Counts[name] = count
		return nil
	})
	return list, err
}

// RemoveOldStats removes the minutes of over 14 days ago, the days and the clients of them of over
// 400 days ago, and the blocked mail of over 90 days ago.
func (s *Store) RemoveOldStats(ctx context.Context) error {
	now := s.now()
	for _, remove := range []struct {
		query string
		until any
	}{
		{s.dialect.DeleteSome("stat_minutes", "minute < ?", "10000"), now.Add(-keepStatMinutes).UTC()},
		{s.dialect.DeleteSome("stat_days", "day < ?", "10000"), now.Add(-keepStatDays).UTC().Format(time.DateOnly)},
		{s.dialect.DeleteSome("client_days", "day < ?", "10000"), now.Add(-keepStatDays).UTC().Format(time.DateOnly)},
		{s.dialect.DeleteSome("blocked_days", "day < ?", "10000"), now.Add(-keepBlocked).UTC().Format(time.DateOnly)},
	} {
		for {
			result, err := s.exec(ctx, remove.query, remove.until)
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil || n < 10000 {
				if err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}
