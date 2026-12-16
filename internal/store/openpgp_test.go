// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/openpgp"
)

// TestOpenPGPKeys: a key is there as long as its address is, and with the same account.
func TestOpenPGPKeys(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.org"); err != nil {
		t.Fatal(err)
	}
	bob := f.addAccount("bob@example.com", 0)
	set := func(account uint64, addr, content string) error {
		return f.SetOpenPGPKey(f.ctx, account, f.address(addr), openpgp.Key{Content: []byte(content), Fingerprint: []byte("print")})
	}
	// published gives what others get, or nothing.
	published := func(addr string) string {
		t.Helper()
		a := f.address(addr)
		content, err := f.OpenPGPKeyByHash(f.ctx, a.Domain, openpgp.Hash(a))
		key, sameErr := f.OpenPGPKey(f.ctx, a)
		if !errors.Is(err, sameErr) && !errors.Is(sameErr, err) || string(key.Content) != string(content) || err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %q, %v and %q, %v", addr, content, err, key.Content, sameErr)
		}
		return string(content)
	}
	domains := func(want ...string) {
		t.Helper()
		if list, err := f.OpenPGPDomains(f.ctx); err != nil || !slices.Equal(list, want) {
			t.Errorf("domains with keys: %q, %v, want %q", list, err, want)
		}
		for _, domain := range []string{"example.com", "example.org", "example.net"} {
			if has, err := f.HasOpenPGPKeys(f.ctx, domain); err != nil || has != slices.Contains(want, domain) {
				t.Errorf("%s has keys: %v, %v", domain, has, err)
			}
		}
	}
	domains()

	for _, test := range []struct {
		account uint64
		addr    string
		want    error
	}{
		{f.account, "ada@example.com", nil}, {f.account, "ada@example.com", nil},
		{f.account, "bob@example.com", ErrNotFound}, {f.account, "eve@example.com", ErrNotFound}, {f.account, "ada@example.net", ErrNotFound},
	} {
		if err := set(test.account, test.addr, "key of "+test.addr); !errors.Is(err, test.want) {
			t.Errorf("setting the key of %s: %v", test.addr, err)
		}
	}
	if got := published("ada@example.com"); got != "key of ada@example.com" {
		t.Errorf("ada: %q", got)
	}
	if got := published("bob@example.com"); got != "" {
		t.Errorf("bob: %q", got)
	}
	domains("example.com")

	// One alias goes with its key. The other only forwards from then on, and so has none either.
	for _, alias := range []string{"gone@example.org", "forwards@example.org"} {
		if err := errors.Join(f.AddAddress(f.ctx, f.account, f.address(alias)), set(f.account, alias, "old")); err != nil {
			t.Fatal(err)
		}
	}
	domains("example.com", "example.org")
	if err := f.AddForward(f.ctx, f.address("forwards@example.org"), f.address("ada@example.net")); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"gone@example.org", "forwards@example.org"} {
		if err := f.RemoveAddress(f.ctx, f.account, f.address(alias)); err != nil {
			t.Fatal(err)
		}
		if err := f.AddAddress(f.ctx, bob, f.address(alias)); err != nil {
			t.Fatal(err)
		}
		if got := published(alias); got != "" {
			t.Errorf("%s is of bob now, and has the key %q", alias, got)
		}
	}
	domains("example.com")

	if err := f.RemoveOpenPGPKey(f.ctx, bob, f.address("ada@example.com")); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob removing the key of ada: %v", err)
	}
	for _, want := range []error{nil, ErrNotFound} {
		if err := f.RemoveOpenPGPKey(f.ctx, f.account, f.address("ada@example.com")); !errors.Is(err, want) {
			t.Errorf("removing: %v, want %v", err, want)
		}
	}
	domains()

	if err := errors.Join(set(bob, "bob@example.com", "key"), f.RemoveAccount(f.ctx, bob)); err != nil {
		t.Fatal(err)
	}
	domains()
}
