// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"testing"
)

func TestCatchAll(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.org"); err != nil {
		t.Fatal(err)
	}
	grace, err := f.AddAccount(f.ctx, NewAccount{Address: f.address("grace@example.org")})
	if err != nil {
		t.Fatal(err)
	}
	// Grace forwards her own mail and is away: neither counts for what is caught.
	f.forward("grace@example.org", "grace@elsewhere.example")
	f.forward("sales@example.com", "somebody@example.org")
	f.forward("team@example.org", "bob@elsewhere.example")
	if err := f.SetVacation(f.ctx, grace, Vacation{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Who sent message 7 hears of a bounce, when that is the address of one that was forwarded.
	key, err := f.srsKey(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	bounce := srsAddress(key, 7, "example.org").String()

	check := func(when string, want map[string]string) {
		t.Helper()
		for addr, want := range want {
			if got := f.routeText(addr, 10, true); got != want {
				t.Errorf("%s, %s: %s, expected %s", when, addr, got, want)
			}
		}
	}
	owner := func(addr string, want uint64) {
		t.Helper()
		got, err := f.Owner(f.ctx, f.address(addr))
		if got != want || want == 0 != errors.Is(err, ErrNotFound) {
			t.Errorf("%s belongs to %d, expected %d, %v", addr, got, want, err)
		}
	}
	refused := map[string]string{"somebody@example.org": ErrNotFound.Error()}
	check("without one", refused)
	owner("somebody@example.org", 0)

	if err := f.SetCatchAll(f.ctx, "example.org", grace); err != nil {
		t.Fatal(err)
	}
	check("with one", map[string]string{
		"somebody@example.org":  "grace@example.org",
		"some+body@example.org": "grace@example.org",
		"grace@example.org":     "grace@example.org grace>grace@elsewhere.example",
		"grace+x@example.org":   "grace@example.org grace>grace@elsewhere.example",
		"team@example.org":      "team>bob@elsewhere.example",
		"sales@example.com":     "grace@example.org",
		"somebody@example.com":  ErrNotFound.Error(),
		bounce:                  ErrNotFound.Error(),
		"srs0=x=1@example.org":  ErrNotFound.Error(),
	})
	owner("somebody@example.org", grace)
	owner("team@example.org", 0)
	owner(bounce, 0)
	if route, err := f.Route(f.ctx, f.address("somebody@example.org"), 10, false); err != nil || len(route.Away) != 0 {
		t.Errorf("somebody gets an answer: %+v, %v", route, err)
	}
	if err := f.UpdateAccount(f.ctx, grace, AccountUpdate{Quota: new(int64(5))}); err != nil {
		t.Fatal(err)
	}
	check("when the mailbox is full", map[string]string{"somebody@example.org": ErrOverQuota.Error()})

	if err := f.SetCatchAll(f.ctx, "example.net", grace); !errors.Is(err, ErrNotFound) {
		t.Errorf("a domain of somebody else: %v", err)
	}
	if err := f.SetCatchAll(f.ctx, "example.org", 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account that is not there: %v", err)
	}
	if err := f.SetCatchAll(f.ctx, "example.org", 0); err != nil {
		t.Fatal(err)
	}
	check("without one again", refused)

	// With the account it is gone as well.
	if err := f.SetCatchAll(f.ctx, "example.org", grace); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveAccount(f.ctx, grace); err != nil {
		t.Fatal(err)
	}
	check("after removing the account", refused)
	if err := f.SetCatchAll(f.ctx, "example.org", grace); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account that was removed: %v", err)
	}
}
