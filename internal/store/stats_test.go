// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"testing"
	"time"
)

func TestStats(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	add := func(at time.Time, list ...Stat) {
		t.Helper()
		if err := f.AddStats(f.ctx, at, list); err != nil {
			t.Fatal(err)
		}
	}
	day := f.clock.Truncate(24 * time.Hour)
	add(day.Add(time.Minute+30*time.Second),
		Stat{"in.messages", "", 3}, Stat{"in.messages", "example.com", 2}, Stat{"in.messages", "example.net", 1},
		Stat{"in.messages", "elsewhere.example", 5}, Stat{"in.bytes", "", 0})
	add(day.Add(time.Minute), Stat{"in.messages", "", 1}, Stat{"in.messages", "example.com", 1}, Stat{"delivery.bounced", "", 2})
	add(day.Add(25*time.Hour), Stat{"in.messages", "", 4}, Stat{"in.messages", "example.net", 4})
	add(day)

	days := func(domain string, from, to time.Time) string {
		t.Helper()
		list, err := f.StatDays(f.ctx, domain, from, to)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, d := range list {
			got += fmt.Sprintf("%s %v; ", d.Day.Format(time.DateOnly), d.Counts)
		}
		return got
	}
	for _, c := range []struct {
		domain   string
		from, to time.Time
		want     string
	}{
		{"", day, day.Add(48 * time.Hour), "2026-12-15 map[delivery.bounced:2 in.messages:4]; 2026-12-16 map[in.messages:4]; "},
		{"", day.Add(24 * time.Hour), day.Add(24 * time.Hour), "2026-12-16 map[in.messages:4]; "},
		{"example.com", day, day.Add(48 * time.Hour), "2026-12-15 map[in.messages:3]; "},
		{"example.net", day, day, "2026-12-15 map[in.messages:1]; "},
		{"elsewhere.example", day, day.Add(48 * time.Hour), ""},
	} {
		if got := days(c.domain, c.from, c.to); got != c.want {
			t.Errorf("days of %q got %q, expected %q", c.domain, got, c.want)
		}
	}

	minutes, err := f.StatMinutes(f.ctx, day, day.Add(time.Hour))
	if err != nil || len(minutes) != 1 || !minutes[0].Minute.Equal(day.Add(time.Minute)) ||
		fmt.Sprint(minutes[0].Counts) != "map[delivery.bounced:2 in.messages:4]" {
		t.Errorf("minutes: %+v, %v", minutes, err)
	}
	if minutes, err := f.StatMinutes(f.ctx, day, day.Add(time.Minute)); err != nil || len(minutes) != 0 {
		t.Errorf("until a minute is without it: %+v, %v", minutes, err)
	}

	domains, err := f.StatDomains(f.ctx, day, day.Add(24*time.Hour))
	if got := fmt.Sprint(domains); err != nil || got != "[{example.com map[in.messages:3]} {example.net map[in.messages:5]}]" {
		t.Errorf("domains: %s, %v", got, err)
	}

	f.clock = day.Add(keepStatMinutes + 2*time.Minute)
	if err := f.RemoveOldStats(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.count("SELECT COUNT(*) FROM stat_minutes"); n != 1 {
		t.Errorf("%d minutes stay", n)
	}
	if got := days("", day, day.Add(48*time.Hour)); got == "" {
		t.Error("the days went with the minutes")
	}
	f.clock = day.Add(keepStatDays + 24*time.Hour + time.Minute)
	if err := f.RemoveOldStats(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := days("", day, day.Add(48*time.Hour)); got != "2026-12-16 map[in.messages:4]; " {
		t.Errorf("after 400 days: %q", got)
	}
}
