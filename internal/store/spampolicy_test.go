// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/bayes"
)

func (f *fixture) remote(s string) address.Address {
	f.t.Helper()
	a, err := address.ParseRemote(s)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestSpamPolicy(t *testing.T) {
	f := newFixture(t)
	bob := f.addAccount("bob@example.com", 0)
	if _, err := f.DomainSpamPolicy(f.ctx, "example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a domain without one: %v", err)
	}
	if _, err := f.AccountSpamPolicy(f.ctx, f.account); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account without one: %v", err)
	}
	for _, p := range []SpamPolicy{
		{Action: "drop"},
		{Level: "paranoid"},
		{Allow: []string{"grace@example.org"}, Block: []string{"Grace@Example.org"}},
		{Block: []string{"not a sender"}},
	} {
		if err := f.SetDomainSpamPolicy(f.ctx, "example.com", p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	if err := f.SetDomainSpamPolicy(f.ctx, "example.net", SpamPolicy{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a domain that is not here: %v", err)
	}
	if err := f.SetDomainSpamPolicy(f.ctx, "Example.COM", SpamPolicy{Allow: []string{"Friend@Example.org"}, Block: []string{"spam.example", "grace@example.org"}}); err != nil {
		t.Fatal(err)
	}
	p, err := f.DomainSpamPolicy(f.ctx, "example.com")
	if err != nil || p.Action != SpamJunk || p.Level != SpamNormal || !slices.Equal(p.Allow, []string{"friend@example.org"}) ||
		!slices.Equal(p.Block, []string{"grace@example.org", "spam.example"}) {
		t.Errorf("the domain has %+v, %v", p, err)
	}
	// The account allows what the domain blocks, and its own come first.
	if err := f.SetAccountSpamPolicy(f.ctx, f.account, SpamPolicy{Action: SpamRefuse, Level: SpamStrict, Allow: []string{"spam.example"}}); err != nil {
		t.Fatal(err)
	}

	ada := f.route("ada@example.com")
	if ada.Block(f.remote("x@mail.spam.example")) || !slices.Equal(ada.Accounts, []uint64{f.account}) {
		t.Errorf("ada does not get mail that she allows: %v", ada.Accounts)
	}
	if !ada.Block(f.remote("grace@example.org")) {
		t.Error("ada gets mail that her domain blocks")
	}
	both := f.route("bob@example.com")
	both.Add(f.route("ada@example.com"))
	if both.Block(f.remote("x@spam.example")) || !slices.Equal(both.Accounts, []uint64{f.account}) {
		t.Errorf("after blocking, %v are left", both.Accounts)
	}
	if bob := f.route("bob@example.com"); bob.Block(f.remote("grace@example.net")) {
		t.Error("bob does not get mail from another")
	}

	for _, test := range []struct {
		author string
		want   []uint64
	}{
		{"friend@example.org", []uint64{bob, f.account}},
		{"x@spam.example", []uint64{f.account}},
		{"grace@example.net", nil},
	} {
		r := f.route("bob@example.com")
		r.Add(f.route("ada@example.com"))
		r.Author = f.remote(test.author)
		if got := r.Allowed(); !slices.Equal(got, test.want) {
			t.Errorf("%s is allowed by %v", test.author, got)
		}
	}

	spam := func(uint64) bool { return true }
	if ada := f.route("ada@example.com"); !ada.RefusesSpam(spam) || ada.RefusesSpam(func(uint64) bool { return false }) {
		t.Error("ada does not refuse spam")
	}
	both = f.route("bob@example.com")
	both.Add(f.route("ada@example.com"))
	if both.RefusesSpam(spam) {
		t.Error("bob refuses spam")
	}

	if err := f.RemoveAccountSpamPolicy(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveAccountSpamPolicy(f.ctx, f.account); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if ada := f.route("ada@example.com"); !ada.Block(f.remote("x@spam.example")) {
		t.Error("the domain does not block for ada")
	}
	if err := f.RemoveDomainSpamPolicy(f.ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if ada := f.route("ada@example.com"); ada.Block(f.remote("x@spam.example")) || ada.rules != nil {
		t.Errorf("ada still has rules: %v", ada.rules)
	}
	if n := f.count("SELECT COUNT(*) FROM spam_senders"); n != 0 {
		t.Errorf("%d senders are left", n)
	}
}

func TestSpamLevel(t *testing.T) {
	for _, test := range []struct {
		rules      *spamRules
		other, own float64
	}{
		{nil, bayes.Sure, bayes.Spam},
		{&spamRules{level: SpamLenient}, bayes.Sure, bayes.Sure},
		{&spamRules{level: SpamNormal}, bayes.Sure, bayes.Spam},
		{&spamRules{level: SpamStrict}, bayes.Spam, 0.90},
	} {
		if other, own := test.rules.limit(false), test.rules.limit(true); other != test.other || own != test.own {
			t.Errorf("%+v: %v and %v", test.rules, other, own)
		}
	}
}
