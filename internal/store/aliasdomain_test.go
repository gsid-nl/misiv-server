// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"slices"
	"testing"
)

func TestAliasDomain(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"example.net", "example.org", "spare.example"} {
		if err := f.AddDomain(f.ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SetAliasDomain(f.ctx, "example.net", "example.com"); err != nil {
		t.Fatal(err)
	}
	if d, err := f.Domain(f.ctx, "example.net"); err != nil || d.AliasOf != "example.com" {
		t.Errorf("example.net: %+v, %v", d, err)
	}
	route := func(addr string) ([]uint64, error) {
		r, err := f.routeTo(addr)
		return r.Accounts, err
	}
	if to, err := route("ada@example.net"); err != nil || !slices.Equal(to, []uint64{f.account}) {
		t.Errorf("ada@example.net: %v, %v", to, err)
	}
	if to, err := route("ada+shop@example.net"); err != nil || !slices.Equal(to, []uint64{f.account}) {
		t.Errorf("ada+shop@example.net: %v, %v", to, err)
	}
	if _, err := route("nobody@example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody@example.net: %v", err)
	}
	if c, err := f.Login(f.ctx, "ada", "example.net"); err != nil || c.Account != f.account {
		t.Errorf("login as ada@example.net: %+v, %v", c, err)
	}
	if owner, err := f.Owner(f.ctx, f.address("ada@example.net")); err != nil || owner != f.account {
		t.Errorf("ada sends as ada@example.net: %d, %v", owner, err)
	}

	// What the alias domain has itself comes first.
	bob := f.addAccount("bob@example.com", 0)
	if err := f.AddAddress(f.ctx, bob, f.address("ada@example.net")); err != nil {
		t.Fatal(err)
	}
	if to, err := route("ada@example.net"); err != nil || !slices.Equal(to, []uint64{bob}) {
		t.Errorf("ada@example.net of bob: %v, %v", to, err)
	}
	if err := f.RemoveAddress(f.ctx, bob, f.address("ada@example.net")); err != nil {
		t.Fatal(err)
	}
	// The catch-all of the other domain, unless the alias domain has one of its own.
	if err := f.SetCatchAll(f.ctx, "example.com", bob); err != nil {
		t.Fatal(err)
	}
	if to, err := route("nobody@example.net"); err != nil || !slices.Equal(to, []uint64{bob}) {
		t.Errorf("nobody@example.net caught: %v, %v", to, err)
	}
	if err := f.SetCatchAll(f.ctx, "example.net", f.account); err != nil {
		t.Fatal(err)
	}
	if to, err := route("nobody@example.net"); err != nil || !slices.Equal(to, []uint64{f.account}) {
		t.Errorf("nobody@example.net caught by its own: %v, %v", to, err)
	}

	for _, test := range []struct {
		name, to string
		err      error
	}{
		{"example.org", "example.org", ErrAliasDomain},
		{"example.org", "example.net", ErrAliasDomain}, // an alias itself
		{"example.com", "example.org", ErrAliasDomain}, // example.net is an alias of it
		{"example.org", "unknown.example", ErrNotFound},
		{"unknown.example", "example.com", ErrNotFound},
	} {
		if err := f.SetAliasDomain(f.ctx, test.name, test.to); !errors.Is(err, test.err) {
			t.Errorf("%s to %s: %v", test.name, test.to, err)
		}
	}

	// A domain with an alias domain stays while it has one.
	if err := f.SetAliasDomain(f.ctx, "example.org", "spare.example"); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveDomain(f.ctx, "spare.example"); !errors.Is(err, ErrInUse) {
		t.Errorf("remove spare.example: %v", err)
	}
	if err := f.RemoveDomain(f.ctx, "example.org"); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveDomain(f.ctx, "spare.example"); err != nil {
		t.Fatal(err)
	}

	// No alias any more.
	if err := f.SetAliasDomain(f.ctx, "example.net", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.SetCatchAll(f.ctx, "example.net", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := route("ada@example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ada@example.net after: %v", err)
	}
	if _, err := f.Login(f.ctx, "ada", "example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("login after: %v", err)
	}
}

// TestDirectoryAliasDomain takes alias domains over from the directory.
func TestDirectoryAliasDomain(t *testing.T) {
	f := newFixture(t)
	d := Directory{
		Has:      DirectoryHas{Domains: true, Aliases: true, Password: true},
		Domains:  []string{"example.com", "example.net", "example.org"},
		Accounts: []DirectoryAccount{{Address: f.address("ada@example.com"), Password: secret}},
		AliasDomains: []DirectoryAliasDomain{
			{Domain: "example.net", To: "example.com"},
			{Domain: "example.org", To: "example.com"},
			{Domain: "example.org", To: "example.net"},
			{Domain: "unknown.example", To: "example.com"},
		},
	}
	r, err := f.ApplyDirectory(f.ctx, d, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) != 2 {
		t.Errorf("skipped: %v", r.Skipped)
	}
	if c, err := f.Login(f.ctx, "ada", "example.net"); err != nil || c.Account != f.account {
		t.Errorf("ada@example.net: %+v, %v", c, err)
	}
	if domain, err := f.Domain(f.ctx, "example.org"); err != nil || domain.AliasOf != "" {
		t.Errorf("example.org, twice in the directory: %+v, %v", domain, err)
	}
	d.AliasDomains = d.AliasDomains[:1]
	if r := f.apply(d, true); r.Any() {
		t.Errorf("again: %+v", r)
	}

	// The alias goes the other way now: in one round.
	d.AliasDomains = []DirectoryAliasDomain{{Domain: "example.com", To: "example.net"}}
	if r := f.apply(d, true); r.Changed != 2 {
		t.Errorf("the other way: %+v", r)
	}
	if domain, err := f.Domain(f.ctx, "example.com"); err != nil || domain.AliasOf != "example.net" {
		t.Errorf("example.com: %+v, %v", domain, err)
	}

	// And none.
	d.AliasDomains = nil
	if r := f.apply(d, true); r.Changed != 1 {
		t.Errorf("none: %+v", r)
	}
}
