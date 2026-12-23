// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// keepBlocked is how long the mail that was blocked is kept.
const keepBlocked = 90 * 24 * time.Hour

// Blocked is a number of messages that were refused or went to Junk as spam (see package
// blocked).
type Blocked struct {
	// ToDomain is the domain here of a recipient, or empty.
	ToDomain string
	// Reason is what happened and why, such as refused blocklist zen.spamhaus.org.
	Reason string
	// IP is the address of the server that brought them, and FromDomain the domain of the
	// envelope sender, or empty for a bounce.
	IP, FromDomain string
	Count          int64
}

func compareBlocked(a, b Blocked) int {
	return cmp.Or(cmp.Compare(a.ToDomain, b.ToDomain), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.IP, b.IP), cmp.Compare(a.FromDomain, b.FromDomain))
}

// AddBlocked adds what was blocked on a day. A domain that is not here becomes empty.
func (s *Store) AddBlocked(ctx context.Context, day time.Time, list []Blocked) error {
	stats := make([]Stat, len(list))
	for i, b := range list {
		stats[i] = Stat{Domain: b.ToDomain}
	}
	here, err := s.domainsHere(ctx, stats)
	if err != nil {
		return err
	}
	sum := map[Blocked]int64{}
	for _, b := range list {
		if !here[b.ToDomain] {
			b.ToDomain = ""
		}
		n := b.Count
		b.Count = 0
		if n > 0 {
			sum[b] += n
		}
	}
	list = list[:0:0]
	for b, n := range sum {
		b.Count = n
		list = append(list, b)
	}
	// In the order of the keys, so two servers that add at the same time do not wait for each
	// other in a circle.
	slices.SortFunc(list, compareBlocked)
	date := day.UTC().Format(time.DateOnly)
	for part := range slices.Chunk(list, statsMax) {
		args := make([]any, 0, 6*len(part))
		for _, b := range part {
			args = append(args, date, b.ToDomain, b.Reason, b.IP, b.FromDomain, b.Count)
		}
		if _, err := s.exec(ctx, "INSERT INTO blocked_days (day, to_domain, reason, ip, from_domain, count) VALUES "+
			marks(len(part), "(?, ?, ?, ?, ?, ?)")+s.dialect.OnDuplicate("day, to_domain, reason, ip, from_domain", "count = blocked_days.count + VALUES(count)"), args...); err != nil {
			return err
		}
	}
	return nil
}

// BlockedFilter is what of the blocked mail to count: from From up to and with To, and of
// what is not empty only that of a domain here, a server or a sender domain.
type BlockedFilter struct {
	From, To   time.Time
	ToDomain   string
	IP         string
	FromDomain string
}

func (f BlockedFilter) where() (string, []any) {
	where := []string{"day BETWEEN ? AND ?"}
	args := []any{f.From.UTC().Format(time.DateOnly), f.To.UTC().Format(time.DateOnly)}
	for _, c := range []struct{ column, value string }{{"to_domain", f.ToDomain}, {"ip", f.IP}, {"from_domain", f.FromDomain}} {
		if c.value != "" {
			where, args = append(where, c.column+" = ?"), append(args, c.value)
		}
	}
	return strings.Join(where, " AND "), args
}

// BlockedColumns are what blocked mail can be counted by.
var BlockedColumns = map[string]string{
	"reason": "reason", "ip": "ip", "from_domain": "from_domain", "to_domain": "to_domain",
}

// BlockedCount is how much mail was blocked with a value of a column, and why.
type BlockedCount struct {
	Value   string
	Count   int64
	Reasons []string
}

// BlockedCounts counts the blocked mail by a column (see BlockedColumns), the most first, at most
// limit of them, or all when limit is 0.
func (s *Store) BlockedCounts(ctx context.Context, f BlockedFilter, by string, limit int) ([]BlockedCount, error) {
	column, ok := BlockedColumns[by]
	if !ok {
		return nil, fmt.Errorf("blocked mail cannot be counted by %q", by)
	}
	where, args := f.where()
	query := "SELECT " + column + ", SUM(count), " + s.dialect.GroupConcat("reason", "reason", "\n", true) + " FROM blocked_days WHERE " + where +
		" GROUP BY " + column + " ORDER BY SUM(count) DESC, " + column
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var list []BlockedCount
	err = scanAll(rows, func() error {
		var c BlockedCount
		var reasons string
		if err := rows.Scan(&c.Value, &c.Count, &reasons); err != nil {
			return err
		}
		c.Reasons = strings.Split(reasons, "\n")
		list = append(list, c)
		return nil
	})
	return list, err
}

// BlockedDays counts the blocked mail per day (YYYY-MM-DD) and reason.
func (s *Store) BlockedDays(ctx context.Context, f BlockedFilter) (map[string]map[string]int64, error) {
	where, args := f.where()
	rows, err := s.db.QueryContext(ctx, "SELECT CAST(day AS CHAR(10)), reason, SUM(count) FROM blocked_days WHERE "+where+" GROUP BY day, reason", args...)
	if err != nil {
		return nil, err
	}
	days := map[string]map[string]int64{}
	err = scanAll(rows, func() error {
		var day, reason string
		var n int64
		if err := rows.Scan(&day, &reason, &n); err != nil {
			return err
		}
		if days[day] == nil {
			days[day] = map[string]int64{}
		}
		days[day][reason] = n
		return nil
	})
	return days, err
}
