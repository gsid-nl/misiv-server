// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestTLSResults(t *testing.T) {
	f := newFixture(t)
	day := f.clock.UTC().Truncate(24 * time.Hour)
	due := day.Add(25 * time.Hour)
	result := func(domain, detail string, sessions uint32) TLSResult {
		return TLSResult{Day: day, Domain: domain, Detail: []byte(detail), Sessions: sessions, SendAt: due}
	}
	add := func(list ...TLSResult) {
		t.Helper()
		if err := f.AddTLSResults(f.ctx, list); err != nil {
			t.Fatal(err)
		}
	}
	add()
	add(result("example.org", "good", 3), result("example.org", "bad", 1))
	later := result("example.net", "good", 1)
	later.SendAt = due.Add(time.Minute)
	add(result("example.org", "bad", 4), later)
	next := result("example.org", "good", 9)
	next.Day, next.SendAt = day.Add(24*time.Hour), due.Add(24*time.Hour)
	add(next)

	take := func() string {
		t.Helper()
		list, err := f.TakeTLSResults(f.ctx)
		if errors.Is(err, ErrNotFound) {
			return "none"
		}
		if err != nil {
			t.Fatal(err)
		}
		got := fmt.Sprintf("%d %s", int(list[0].Day.Sub(day)/(24*time.Hour)), list[0].Domain)
		for _, r := range list {
			got += fmt.Sprintf(" %s:%d", r.Detail, r.Sessions)
		}
		return got
	}
	check := func(when time.Time, want ...string) {
		t.Helper()
		f.clock = when
		for _, want := range want {
			if got := take(); got != want {
				t.Errorf("at %s got %q, expected %q", when.Format(time.DateTime), got, want)
			}
		}
	}
	check(due.Add(-time.Second), "none")
	check(due.Add(time.Minute), "0 example.org bad:5 good:3", "0 example.net good:1", "none")
	if err := f.RemoveTLSResults(f.ctx, day, "example.org"); err != nil {
		t.Fatal(err)
	}
	// The other one was not removed, so it failed.
	check(due.Add(62*time.Minute), "0 example.net good:1", "none")
	check(due.Add(24*time.Hour), "0 example.net good:1", "1 example.org good:9", "none")
	f.clock = day.Add(5 * 24 * time.Hour)
	if err := f.RemoveOldTLSResults(f.ctx); err != nil {
		t.Fatal(err)
	}
	check(f.clock, "1 example.org good:9", "none")
}
