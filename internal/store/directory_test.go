// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/password"
)

// secret is a hash of Dovecot for the password "secret".
const secret = "{BLF-CRYPT}$2y$05$ACTljjeqRDalvgRiT/C2iuWFs1SXBtbXRJ2mW8kmDB.luxj8g9epC"

func (f *fixture) addresses(texts ...string) []address.Address {
	f.t.Helper()
	var list []address.Address
	for _, text := range texts {
		list = append(list, f.address(text))
	}
	return list
}

func (f *fixture) apply(d Directory, full bool) DirectoryResult {
	f.t.Helper()
	r, err := f.ApplyDirectory(f.ctx, d, full, false)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(r.Skipped) > 0 {
		f.t.Errorf("skipped: %v", r.Skipped)
	}
	return r
}

// password checks that an address logs in with a password.
func (f *fixture) password(addr, pw string) {
	f.t.Helper()
	c, err := f.Login(f.ctx, f.address(addr).Local, f.address(addr).Domain)
	if err != nil {
		f.t.Fatal(err)
	}
	if ok, err := password.Verify(c.PasswordHash, pw); !ok || err != nil {
		f.t.Errorf("%s does not log in with %q: hash %q, %v", addr, pw, c.PasswordHash, err)
	}
}

func (f *fixture) routeTo(addr string) (Route, error) {
	return f.Route(f.ctx, f.address(addr), 100, false)
}

func TestDirectory(t *testing.T) {
	f := newFixture(t)
	message := f.add(f.account, f.put("Subject: before\r\n\r\nhello\r\n"), f.inbox)
	has := DirectoryHas{Domains: true, Aliases: true, Password: true, Name: true, Quota: true, Suspended: true, NoSending: true, Forwards: true}
	d := Directory{
		Has:     has,
		Domains: []string{"example.com", "example.org"},
		Accounts: []DirectoryAccount{
			{Address: f.address("ada@example.com"), Password: secret, Name: "Ada", Quota: 1 << 30},
			{Address: f.address("bob@example.org"), Password: "{PLAIN}bobs", Name: "Bob", NoSending: true},
			{Address: f.address("carol@example.org"), Forwards: f.addresses("x@elsewhere.example"), Keep: false},
		},
		Aliases: []DirectoryAlias{
			{Address: f.address("info@example.org"), To: f.addresses("bob@example.org")},
			{Address: f.address("team@example.org"), To: f.addresses("ada@example.com", "x@elsewhere.example")},
			{Address: address.Address{Domain: "example.org"}, To: f.addresses("bob@example.org")},
			// As ISPConfig has it: the account keeps its mail when it is one of the destinations.
			{Address: f.address("carol@example.org"), To: f.addresses("carol@example.org", "y@elsewhere.example")},
		},
	}
	if r := f.apply(d, true); r.Added == 0 || r.Changed == 0 || r.Gone+r.Removed != 0 {
		t.Errorf("first: %+v", r)
	}
	ada, err := f.Account(f.ctx, f.address("ada@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !ada.FromDirectory || ada.ID != f.account || ada.Name != "Ada" || ada.Quota != 1<<30 {
		t.Errorf("ada was not taken over as she was: %+v", ada)
	}
	if _, err := f.read(f.account, message); err != nil {
		t.Errorf("the mail of ada: %v", err)
	}
	f.password("ada@example.com", "secret")
	f.password("bob@example.org", "bobs")
	bob, err := f.Account(f.ctx, f.address("bob@example.org"))
	if err != nil || !bob.NoSending || bob.NoReceiving || !slices.Equal(bob.Aliases, f.addresses("info@example.org")) {
		t.Errorf("bob: %+v, %v", bob, err)
	}
	if r, err := f.routeTo("info@example.org"); err != nil || !slices.Equal(r.Accounts, []uint64{bob.ID}) {
		t.Errorf("info: %+v, %v", r, err)
	}
	if r, err := f.routeTo("nobody@example.org"); err != nil || !slices.Equal(r.Accounts, []uint64{bob.ID}) {
		t.Errorf("caught: %+v, %v", r, err)
	}
	if r, err := f.routeTo("team@example.org"); err != nil || !slices.Equal(r.Accounts, []uint64{ada.ID}) || len(r.Forwards) != 1 {
		t.Errorf("team: %+v, %v", r, err)
	}
	if fw, err := f.Forwarding(f.ctx, f.address("carol@example.org")); err != nil || !fw.Keep || len(fw.To) != 2 {
		t.Errorf("carol: %+v, %v", fw, err)
	}
	for _, name := range []string{"example.com", "example.org"} {
		if domain, err := f.Domain(f.ctx, name); err != nil || !domain.FromDirectory {
			t.Errorf("%s: %+v, %v", name, domain, err)
		}
	}
	if from, err := f.AddressFromDirectory(f.ctx, f.address("info@example.org")); err != nil || !from {
		t.Errorf("info is from the directory: %v, %v", from, err)
	}

	// The same once more changes nothing.
	if r := f.apply(d, true); r.Any() {
		t.Errorf("again: %+v", r)
	}

	// Ada logs in and gets a hash of Argon2id: the directory still has the old one, and that
	// is no new password.
	if _, err := f.UpgradePassword(f.ctx, ada.ID, secret[len("{BLF-CRYPT}"):], password.Hash("secret")); err != nil {
		t.Fatal(err)
	}
	if r := f.apply(d, true); r.Any() {
		t.Errorf("after a new hash: %+v", r)
	}

	// A new password, and an alias that forwards now.
	d.Accounts[1].Password = "{PLAIN}new"
	d.Aliases[0].To = f.addresses("x@elsewhere.example")
	if r := f.apply(d, true); r.Changed != 2 {
		t.Errorf("new password and alias: %+v", r)
	}
	f.password("bob@example.org", "new")
	if r, err := f.routeTo("info@example.org"); err != nil || len(r.Accounts) != 0 || len(r.Forwards) != 1 {
		t.Errorf("info forwards: %+v, %v", r, err)
	}

	// Bob is no longer in the directory: he cannot log in and gets no mail, but his mail stays.
	withBob := d.Accounts
	d.Accounts = slices.Delete(slices.Clone(d.Accounts), 1, 2)
	if r := f.apply(d, true); r.Gone != 1 {
		t.Errorf("bob gone: %+v", r)
	}
	if c, err := f.Login(f.ctx, "bob", "example.org"); err != nil || c.PasswordHash != "" {
		t.Errorf("bob logs in: %+v, %v", c, err)
	}
	if _, err := f.routeTo("bob@example.org"); !errors.Is(err, ErrNotReceiving) {
		t.Errorf("mail for bob: %v", err)
	}
	if bob, err := f.Account(f.ctx, f.address("bob@example.org")); err != nil || bob.GoneSince != f.clock {
		t.Errorf("bob gone since: %+v, %v", bob, err)
	}

	// He comes back.
	d.Accounts = withBob
	if r := f.apply(d, true); r.Changed != 1 {
		t.Errorf("bob back: %+v", r)
	}
	f.password("bob@example.org", "new")

	// He goes, and 30 days later his account goes too.
	d.Accounts = slices.Delete(slices.Clone(d.Accounts), 1, 2)
	f.apply(d, true)
	f.clock = f.clock.Add(goneFor)
	if r := f.apply(d, true); r.Removed != 1 {
		t.Errorf("bob removed: %+v", r)
	}
	if _, err := f.Account(f.ctx, f.address("bob@example.org")); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob after 30 days: %v", err)
	}
	// The catch-all went with him.
	if _, err := f.routeTo("nobody@example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("caught after bob: %v", err)
	}
}

// TestDirectoryAliasOfAlias has a catch-all and an alias to an alias of an account, as Vantage CP
// has: they are all mail of the account after the first round.
func TestDirectoryAliasOfAlias(t *testing.T) {
	f := newFixture(t)
	d := Directory{
		Has:      DirectoryHas{Domains: true, Aliases: true, Password: true},
		Domains:  []string{"example.org"},
		Accounts: []DirectoryAccount{{Address: f.address("inbox@example.org"), Password: secret}},
		Aliases: []DirectoryAlias{
			{Address: address.Address{Domain: "example.org"}, To: f.addresses("invoices@example.org")},
			{Address: f.address("bills@example.org"), To: f.addresses("invoices@example.org")},
			{Address: f.address("invoices@example.org"), To: f.addresses("inbox@example.org")},
		},
	}
	f.apply(d, true)
	inbox, err := f.Account(f.ctx, f.address("inbox@example.org"))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"invoices@example.org", "bills@example.org", "nobody@example.org"} {
		if r, err := f.routeTo(addr); err != nil || !slices.Equal(r.Accounts, []uint64{inbox.ID}) || len(r.Forwards) != 0 {
			t.Errorf("%s: %+v, %v", addr, r, err)
		}
	}
	if r := f.apply(d, true); r.Any() {
		t.Errorf("again: %+v", r)
	}

	// The alias goes to another account now, and what goes through it follows in the same round.
	d.Accounts = append(d.Accounts, DirectoryAccount{Address: f.address("books@example.org"), Password: secret})
	d.Aliases[2].To = f.addresses("books@example.org")
	f.apply(d, true)
	books, err := f.Account(f.ctx, f.address("books@example.org"))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"invoices@example.org", "bills@example.org", "nobody@example.org"} {
		if r, err := f.routeTo(addr); err != nil || !slices.Equal(r.Accounts, []uint64{books.ID}) {
			t.Errorf("%s after the move: %+v, %v", addr, r, err)
		}
	}
	if r := f.apply(d, true); r.Any() {
		t.Errorf("again after the move: %+v", r)
	}

	// Two aliases that go to each other go to no account, and the round ends.
	d.Aliases = append(d.Aliases,
		DirectoryAlias{Address: f.address("ping@example.org"), To: f.addresses("pong@example.org")},
		DirectoryAlias{Address: f.address("pong@example.org"), To: f.addresses("ping@example.org")})
	if _, err := f.ApplyDirectory(f.ctx, d, true, false); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryConflicts(t *testing.T) {
	f := newFixture(t)
	if err := f.AddAddress(f.ctx, f.account, f.address("info@example.com")); err != nil {
		t.Fatal(err)
	}
	d := Directory{
		Has: DirectoryHas{Aliases: true, Password: true},
		Accounts: []DirectoryAccount{
			{Address: f.address("info@example.com"), Password: secret},
			{Address: f.address("bob@example.com"), Password: "not a hash"},
		},
		Aliases: []DirectoryAlias{{Address: f.address("sales@example.com"), To: f.addresses("bob@example.com")}},
	}
	r, err := f.ApplyDirectory(f.ctx, d, true, false)
	if err != nil {
		t.Fatal(err)
	}
	// info is an alias of ada, who is not in the directory; bob comes without a password.
	if len(r.Skipped) != 2 || r.Added != 2 {
		t.Errorf("%+v", r)
	}
	if c, err := f.Login(f.ctx, "bob", "example.com"); err != nil || c.PasswordHash != "" {
		t.Errorf("bob: %+v, %v", c, err)
	}
	if r, err := f.routeTo("sales@example.com"); err != nil || len(r.Accounts) != 1 {
		t.Errorf("sales: %+v, %v", r, err)
	}
	// Without a list of domains, those of the addresses are the domains of the directory.
	if domain, err := f.Domain(f.ctx, "example.com"); err != nil || !domain.FromDirectory {
		t.Errorf("example.com: %+v, %v", domain, err)
	}
}

func TestDirectoryTooManyGone(t *testing.T) {
	f := newFixture(t)
	d := Directory{Has: DirectoryHas{Domains: true}, Domains: []string{"example.com"}}
	for i := range 8 {
		d.Accounts = append(d.Accounts, DirectoryAccount{Address: f.address(fmt.Sprintf("user%d@example.com", i))})
	}
	f.apply(d, true)
	d.Accounts = d.Accounts[:1]
	if _, err := f.ApplyDirectory(f.ctx, d, true, false); !errors.Is(err, ErrTooManyGone) {
		t.Errorf("7 of 8 gone: %v", err)
	}
	if r, err := f.ApplyDirectory(f.ctx, d, true, true); err != nil || r.Gone != 7 {
		t.Errorf("with force: %+v, %v", r, err)
	}
	// A part never takes anything away.
	if r := f.apply(Directory{Has: d.Has, Domains: d.Domains}, false); r.Any() {
		t.Errorf("an empty part: %+v", r)
	}
}

func TestDirectoryRefresh(t *testing.T) {
	f := newFixture(t)
	asked := map[address.Address]int{}
	f.SetDirectory(func(ctx context.Context, a address.Address) bool {
		asked[a]++
		if a.Local != "dave" {
			return false
		}
		r, err := f.ApplyDirectory(ctx, Directory{
			Has:      DirectoryHas{Domains: true, Password: true},
			Domains:  []string{"example.net"},
			Accounts: []DirectoryAccount{{Address: a, Password: secret}},
		}, false, false)
		if err != nil {
			t.Error(err)
		}
		return r.Any()
	})
	// Mail for a domain and an address that the server did not have yet.
	if r, err := f.routeTo("dave@example.net"); err != nil || len(r.Accounts) != 1 {
		t.Errorf("dave: %+v, %v", r, err)
	}
	if _, err := f.routeTo("eve@example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("eve: %v", err)
	}
	if c, err := f.Login(f.ctx, "frank", "example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("frank: %+v, %v", c, err)
	}
	f.password("dave@example.net", "secret")
	if asked[f.address("dave@example.net")] != 1 || asked[f.address("eve@example.net")] != 1 || asked[f.address("frank@example.net")] != 1 {
		t.Errorf("asked: %v", asked)
	}
}
