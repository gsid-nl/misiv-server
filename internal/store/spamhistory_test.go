// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSpamHistory(t *testing.T) {
	f := newFixture(t)
	score := 0.97
	long := strings.Repeat("ä", 300)
	list := []SpamHistory{
		{At: f.clock.Add(-10 * 24 * time.Hour), LogID: "old", IP: "192.0.2.9", MailFrom: "old@old.example", Outcome: "inbox"},
		{
			At: f.clock.Add(-time.Hour), LogID: "abc", IP: "192.0.2.1", Helo: "mail.bank.example", Host: "unknown", TLS: "TLS 1.3",
			MailFrom: "Info@Bank.Example", Author: "info@bank.example", AuthorName: "Bank", Subject: "Your account\x00 " + long, MessageID: "1@bank.example",
			Size: 1234, SPF: "pass", DKIM: []string{"bank.example=pass", "other.example=fail"}, DMARC: "pass", ARC: "none", Outcome: "junk",
			Reasons: []string{"blocklist junk.example", "own filter"}, Filter: "", Young: "bank.example (3 days)", Forwarded: []string{"sales@example.com to x@elsewhere.example"},
			Duration: 1500 * time.Millisecond,
			To:       []SpamHistoryTo{{"ada@example.com", "junk", &score}, {"grace@Example.com", "inbox", nil}, {"ada@example.com", "junk", nil}},
		},
		{At: f.clock.Add(-time.Minute), IP: "2001:db8::1", MailFrom: "", Outcome: "refused", Reasons: []string{"2001:db8::1 is on the blocklist bl.example"},
			To: []SpamHistoryTo{{"ada@example.com", "refused", nil}}},
		{At: f.clock, LogID: "def", IP: "192.0.2.1", MailFrom: "news@shop.example", Subject: "100% off_today", Outcome: "inbox",
			To: []SpamHistoryTo{{"sales@other.example", "forwarded", nil}}},
	}
	if err := f.AddSpamHistory(f.ctx, list); err != nil {
		t.Fatal(err)
	}
	ids := func(filter SpamHistoryFilter, limit int) string {
		t.Helper()
		got, err := f.SpamHistoryList(f.ctx, filter, limit)
		if err != nil {
			t.Fatal(err)
		}
		var logs []string
		for _, h := range got {
			logs = append(logs, h.LogID)
		}
		return strings.Join(logs, ",")
	}
	for _, c := range []struct {
		filter SpamHistoryFilter
		limit  int
		want   string
	}{
		{SpamHistoryFilter{}, 10, "def,,abc,old"},
		{SpamHistoryFilter{}, 2, "def,"},
		{SpamHistoryFilter{Domain: "example.com"}, 10, ",abc"},
		{SpamHistoryFilter{IP: "192.0.2.1"}, 10, "def,abc"},
		{SpamHistoryFilter{Sender: "bank.example"}, 10, "abc"},
		{SpamHistoryFilter{Outcome: "refused"}, 10, ""},
		{SpamHistoryFilter{Search: "ACCOUNT"}, 10, "abc"},
		{SpamHistoryFilter{Search: "bank"}, 10, "abc"},
		// % and _ are only themselves.
		{SpamHistoryFilter{Search: "0% off_"}, 10, "def"},
		{SpamHistoryFilter{Search: "0%_off"}, 10, ""},
	} {
		if got := ids(c.filter, c.limit); got != c.want {
			t.Errorf("%+v: got %q, expected %q", c.filter, got, c.want)
		}
	}
	all, err := f.SpamHistoryList(f.ctx, SpamHistoryFilter{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(SpamHistoryFilter{Before: all[1].ID}, 10); got != "abc,old" {
		t.Errorf("before: got %q", got)
	}
	if got := ids(SpamHistoryFilter{Outcome: "refused"}, 10); got != "" || len(all[1].To) != 1 || all[1].Outcome != "refused" {
		t.Errorf("refused: got %q, %+v", got, all[1])
	}

	h, err := f.SpamHistoryEntry(f.ctx, all[2].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !h.At.Equal(list[1].At) || h.Host != "unknown" || h.TLS != "TLS 1.3" || h.MailFrom != "Info@Bank.Example" || h.Size != 1234 ||
		h.Duration != 1500*time.Millisecond || h.Young != "bank.example (3 days)" || h.Subject != "Your account "+strings.Repeat("ä", 255-len("Your account ")) ||
		!slices.Equal(h.DKIM, list[1].DKIM) || !slices.Equal(h.Reasons, list[1].Reasons) || !slices.Equal(h.Forwarded, list[1].Forwarded) {
		t.Errorf("got %+v", h)
	}
	var to []string
	for _, t := range h.To {
		s := "-"
		if t.Score != nil {
			s = fmt.Sprintf("%.2f", *t.Score)
		}
		to = append(to, t.Address+" "+t.Outcome+" "+s)
	}
	if got := strings.Join(to, ", "); got != "ada@example.com junk 0.97, grace@Example.com inbox -" {
		t.Errorf("to: got %q", got)
	}
	if _, err := f.SpamHistoryEntry(f.ctx, all[0].ID+100); !errors.Is(err, ErrNotFound) {
		t.Errorf("an entry that is not there: %v", err)
	}

	counts, err := f.SpamHistoryCounts(f.ctx, SpamHistoryFilter{IP: "192.0.2.1", Outcome: "junk", Before: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(counts, map[string]int64{"inbox": 1, "junk": 1}) {
		t.Errorf("counts %v", counts)
	}

	minutes, err := f.SpamHistoryMinutes(f.ctx, SpamHistoryFilter{Outcome: "junk", Before: 1}, f.clock.Add(-2*time.Hour), f.clock.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range minutes {
		got = append(got, fmt.Sprintf("%s %s %d", m.Minute.Format("15:04"), m.Outcome, m.Count))
	}
	slices.Sort(got)
	if want := "11:00 junk 1, 11:59 refused 1, 12:00 inbox 1"; strings.Join(got, ", ") != want {
		t.Errorf("minutes: got %q, expected %q", got, want)
	}
	if minutes, err := f.SpamHistoryMinutes(f.ctx, SpamHistoryFilter{Domain: "example.com"}, f.clock.Add(-2*time.Hour), f.clock); err != nil || len(minutes) != 2 {
		t.Errorf("minutes of a domain: %v, %v", minutes, err)
	}

	since := SpamHistoryFilter{Since: f.clock.Add(-2 * time.Hour), Until: f.clock}
	if counts, err := f.SpamHistoryCounts(f.ctx, since); err != nil || !maps.Equal(counts, map[string]int64{"junk": 1, "refused": 1}) {
		t.Errorf("counts of two hours: %v, %v", counts, err)
	}
	tops := func(filter SpamHistoryFilter, by string, limit int) string {
		t.Helper()
		list, err := f.SpamHistoryTops(f.ctx, filter, by, limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, top := range list {
			keys := slices.Sorted(maps.Keys(top.Counts))
			var counts []string
			for _, k := range keys {
				counts = append(counts, fmt.Sprintf("%s=%d", k, top.Counts[k]))
			}
			got = append(got, fmt.Sprintf("%s %s %d [%s]", top.Value, top.Host, top.Total, strings.Join(counts, " ")))
		}
		return strings.Join(got, "; ")
	}
	for _, c := range []struct {
		filter SpamHistoryFilter
		by     string
		limit  int
		want   string
	}{
		{SpamHistoryFilter{}, "ip", 10, "192.0.2.1 unknown 2 [inbox=1 junk=1]; 192.0.2.9  1 [inbox=1]; 2001:db8::1  1 [refused=1]"},
		{SpamHistoryFilter{Outcome: "junk"}, "ip", 1, "192.0.2.1 unknown 2 [inbox=1 junk=1]"},
		{since, "sender", 10, "  1 [refused=1]; bank.example  1 [junk=1]"},
		{SpamHistoryFilter{}, "domain", 10, "example.com  3 [inbox=1 junk=1 refused=1]; other.example  1 [forwarded=1]"},
		{SpamHistoryFilter{IP: "192.0.2.1"}, "domain", 10, "example.com  2 [inbox=1 junk=1]; other.example  1 [forwarded=1]"},
	} {
		if got := tops(c.filter, c.by, c.limit); got != c.want {
			t.Errorf("%+v by %s: got %q, expected %q", c.filter, c.by, got, c.want)
		}
	}
	if _, err := f.SpamHistoryTops(f.ctx, SpamHistoryFilter{}, "subject", 10); err == nil {
		t.Error("a top by subject")
	}

	if err := f.RemoveOldSpamHistory(f.ctx, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := ids(SpamHistoryFilter{}, 10); got != "def,,abc" {
		t.Errorf("after a week: %q", got)
	}
	if err := f.RemoveOldSpamHistory(f.ctx, 0); err != nil {
		t.Fatal(err)
	}
	// The last is of now, and stays.
	if got := ids(SpamHistoryFilter{}, 10); got != "def" {
		t.Errorf("without keeping: %q", got)
	}
	var left int
	if err := f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM spam_history_to").Scan(&left); err != nil || left != 1 {
		t.Errorf("%d recipients left, %v", left, err)
	}
}
