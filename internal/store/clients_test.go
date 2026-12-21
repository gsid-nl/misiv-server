// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestClients(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	bob := f.addAccount("bob@example.net", 0)
	day := f.clock.Truncate(24 * time.Hour)
	thunderbird := Client{Protocol: "imap", Program: "Thunderbird", Version: "128.5.0", OS: "Linux", Security: "tls", TLSVersion: "1.3", IPVersion: 6}
	newer := thunderbird
	newer.Version = "128.6.0"
	iPhone := Client{Protocol: "imap", Program: "iPhone Mail", Version: "22B91", OS: "iOS", OSVersion: "18.1.1", Security: "starttls", TLSVersion: "1.2", IPVersion: 4}
	sending := Client{Protocol: "submission", Security: "none", IPVersion: 4}
	add := func(at time.Time, list ...ClientLogins) {
		t.Helper()
		if err := f.AddClients(f.ctx, at, list); err != nil {
			t.Fatal(err)
		}
	}
	add(day.Add(time.Hour), ClientLogins{f.account, thunderbird, 3}, ClientLogins{bob, iPhone, 2}, ClientLogins{999_999, iPhone, 1},
		ClientLogins{bob, sending, 0})
	add(day.Add(2*time.Hour), ClientLogins{f.account, thunderbird, 2}, ClientLogins{bob, sending, 1})
	add(day.Add(25*time.Hour), ClientLogins{f.account, newer, 4}, ClientLogins{bob, thunderbird, 1})
	add(day.Add(-401*24*time.Hour), ClientLogins{f.account, iPhone, 7})

	counts := func(domain string, from, to time.Time, by ...string) string {
		t.Helper()
		list, err := f.ClientCounts(f.ctx, domain, from, to, by...)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range list {
			got = append(got, fmt.Sprintf("%s %d/%d", strings.Join(c.Values, ","), c.Accounts, c.Logins))
		}
		return strings.Join(got, "; ")
	}
	two := day.Add(24 * time.Hour)
	for _, c := range []struct {
		domain   string
		from, to time.Time
		by       []string
		want     string
	}{
		{"", day, two, nil, " 2/13"},
		{"", day, two, []string{"program"}, "Thunderbird 2/10; iPhone Mail 1/2;  1/1"},
		{"", day, two, []string{"program", "version"}, "Thunderbird,128.5.0 2/6; Thunderbird,128.6.0 1/4; iPhone Mail,22B91 1/2; , 1/1"},
		{"", day, two, []string{"os", "os_version"}, "Linux, 2/10; iOS,18.1.1 1/2; , 1/1"},
		{"", day, two, []string{"protocol", "security"}, "imap,tls 2/10; imap,starttls 1/2; submission,none 1/1"},
		{"", day, two, []string{"tls_version"}, "1.3 2/10; 1.2 1/2;  1/1"},
		{"", day, two, []string{"ip_version"}, "6 2/10; 4 1/3"},
		{"", day, day, []string{"program"}, "Thunderbird 1/5; iPhone Mail 1/2;  1/1"},
		{"example.net", day, two, []string{"program"}, "iPhone Mail 1/2;  1/1; Thunderbird 1/1"},
		{"elsewhere.example", day, two, []string{"program"}, ""},
		{"", day.Add(-401 * 24 * time.Hour), day.Add(-401 * 24 * time.Hour), []string{"program"}, "iPhone Mail 1/7"},
	} {
		if got := counts(c.domain, c.from, c.to, c.by...); got != c.want {
			t.Errorf("%q by %v: got %q, expected %q", c.domain, c.by, got, c.want)
		}
	}
	if _, err := f.ClientCounts(f.ctx, "", day, day, "account_id"); err == nil {
		t.Error("counted by account_id")
	}

	list, err := f.AccountClients(f.ctx, f.account, day, two)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range list {
		got = append(got, fmt.Sprintf("%s %s %s %s %d", c.Program, c.Version, c.First.Format(time.DateOnly), c.Last.Format(time.DateOnly), c.Logins))
	}
	if want := "Thunderbird 128.6.0 2026-12-16 2026-12-16 4; Thunderbird 128.5.0 2026-12-15 2026-12-15 5"; strings.Join(got, "; ") != want {
		t.Errorf("clients of ada: %q, expected %q", strings.Join(got, "; "), want)
	}

	if err := f.RemoveOldStats(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := counts("", day.Add(-401*24*time.Hour), two, "program"); got != "Thunderbird 2/10; iPhone Mail 1/2;  1/1" {
		t.Errorf("after removing old days: %q", got)
	}
}
