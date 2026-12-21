// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBlocked(t *testing.T) {
	f := newFixture(t)
	day := f.clock.Truncate(24 * time.Hour)
	add := func(at time.Time, list ...Blocked) {
		t.Helper()
		if err := f.AddBlocked(f.ctx, at, list); err != nil {
			t.Fatal(err)
		}
	}
	add(day.Add(time.Hour),
		Blocked{"example.com", "refused blocklist zen.spamhaus.org", "192.0.2.1", "spam.example", 3},
		Blocked{"example.com", "junk filter", "192.0.2.2", "bank.example", 1},
		Blocked{"elsewhere.example", "refused blocklist zen.spamhaus.org", "192.0.2.1", "spam.example", 2},
		Blocked{"", "refused blocklist zen.spamhaus.org", "192.0.2.1", "spam.example", 1},
		Blocked{"example.com", "junk filter", "192.0.2.3", "", 0})
	add(day.Add(25*time.Hour), Blocked{"example.com", "junk dmarc", "2001:db8::1", "bank.example", 2})
	add(day.Add(-91*24*time.Hour), Blocked{"example.com", "refused dmarc", "192.0.2.9", "old.example", 5})

	counts := func(filter BlockedFilter, by string, limit int) string {
		t.Helper()
		list, err := f.BlockedCounts(f.ctx, filter, by, limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range list {
			got = append(got, fmt.Sprintf("%s %d [%s]", c.Value, c.Count, strings.Join(c.Reasons, ",")))
		}
		return strings.Join(got, "; ")
	}
	two := BlockedFilter{From: day, To: day.Add(24 * time.Hour)}
	for _, c := range []struct {
		filter BlockedFilter
		by     string
		limit  int
		want   string
	}{
		{two, "reason", 0, "refused blocklist zen.spamhaus.org 6 [refused blocklist zen.spamhaus.org]; junk dmarc 2 [junk dmarc]; junk filter 1 [junk filter]"},
		{two, "ip", 0, "192.0.2.1 6 [refused blocklist zen.spamhaus.org]; 2001:db8::1 2 [junk dmarc]; 192.0.2.2 1 [junk filter]"},
		{two, "from_domain", 1, "spam.example 6 [refused blocklist zen.spamhaus.org]"},
		{two, "to_domain", 0, "example.com 6 [junk dmarc,junk filter,refused blocklist zen.spamhaus.org];  3 [refused blocklist zen.spamhaus.org]"},
		{BlockedFilter{From: day, To: day.Add(24 * time.Hour), FromDomain: "bank.example"}, "reason", 0, "junk dmarc 2 [junk dmarc]; junk filter 1 [junk filter]"},
		{BlockedFilter{From: day, To: day, ToDomain: "example.com", IP: "192.0.2.1"}, "reason", 0, "refused blocklist zen.spamhaus.org 3 [refused blocklist zen.spamhaus.org]"},
	} {
		if got := counts(c.filter, c.by, c.limit); got != c.want {
			t.Errorf("%+v by %s: got %q, expected %q", c.filter, c.by, got, c.want)
		}
	}
	if _, err := f.BlockedCounts(f.ctx, two, "count", 0); err == nil {
		t.Error("counted by count")
	}
	days, err := f.BlockedDays(f.ctx, two)
	if err != nil || fmt.Sprint(days) != "map[2026-12-15:map[junk filter:1 refused blocklist zen.spamhaus.org:6] 2026-12-16:map[junk dmarc:2]]" {
		t.Errorf("days: %v, %v", days, err)
	}

	old := BlockedFilter{From: day.Add(-91 * 24 * time.Hour), To: day}
	if got := counts(old, "ip", 0); !strings.Contains(got, "192.0.2.9 5") {
		t.Errorf("before removing: %q", got)
	}
	if err := f.RemoveOldStats(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := counts(old, "ip", 0); strings.Contains(got, "192.0.2.9") {
		t.Errorf("after removing: %q", got)
	}
}
