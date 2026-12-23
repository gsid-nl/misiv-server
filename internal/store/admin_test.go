// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

func TestDomains(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"example.org", "example.net"} {
		if err := f.AddDomain(f.ctx, name, arc.Key{Domain: name, Selector: "s1", Signer: ed25519.NewKeyFromSeed(make([]byte, 32))}); err != nil {
			t.Fatal(err)
		}
	}
	for _, alias := range []string{"info@example.com", "ada@example.net"} {
		if err := f.AddAddress(f.ctx, f.account, f.address(alias)); err != nil {
			t.Fatal(err)
		}
	}
	f.forward("sales@example.net", "ada@example.com")
	f.add(f.account, f.put("12345"), f.inbox)
	if err := f.SetCatchAll(f.ctx, "example.org", f.account); err != nil {
		t.Fatal(err)
	}
	all := []Domain{{"example.com", f.clock, 1, 2, 5, "", false, ""}, {"example.net", f.clock, 0, 2, 0, "", false, ""}, {"example.org", f.clock, 0, 0, 0, "ada@example.com", false, ""}}
	for _, test := range []struct {
		after string
		limit int
		want  []Domain
	}{{"", 10, all}, {"", 2, all[:2]}, {"example.net", 2, all[2:]}, {"example.org", 2, nil}} {
		if list, err := f.Domains(f.ctx, test.after, test.limit); err != nil || !slices.Equal(list, test.want) {
			t.Errorf("%d after %q: %+v, %v", test.limit, test.after, list, err)
		}
	}
	if d, err := f.Domain(f.ctx, "example.net"); err != nil || d != all[1] {
		t.Errorf("one domain: %+v, %v", d, err)
	}
	if _, err := f.Domain(f.ctx, "example.edu"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a domain that is not there: %v", err)
	}

	if err := f.AddDomain(f.ctx, "mail.example.edu"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"example.com": true, "example.edu": true, "www.example.com": false, "ample.com": false, "example.info": false} {
		if has, err := f.HasDomain(f.ctx, name); err != nil || has != want {
			t.Errorf("%s is here: %v, %v", name, has, err)
		}
	}

	if err := f.RemoveDomain(f.ctx, "example.net"); !errors.Is(err, ErrInUse) {
		t.Errorf("removing one with addresses: %v", err)
	}
	if err := f.RemoveDomain(f.ctx, "example.org"); err != nil {
		t.Error(err)
	}
	if err := f.RemoveDomain(f.ctx, "example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing one that is gone: %v", err)
	}
}

func TestAccountsOfDomain(t *testing.T) {
	f := newFixture(t)
	if err := f.AddDomain(f.ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	bob, err := f.AddAccount(f.ctx, NewAccount{
		Address: f.address("bob@example.net"), Aliases: []address.Address{f.address("z@example.com"), f.address("b@example.net")}, Name: "Bob", PasswordHash: "x", Quota: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	ada := Account{ID: f.account, Address: f.address("ada@example.com"), CreatedAt: f.clock}
	other := Account{
		ID: bob, Address: f.address("bob@example.net"), Aliases: []address.Address{f.address("z@example.com"), f.address("b@example.net")}, Name: "Bob", Quota: 100,
		HasPassword: true, CreatedAt: f.clock,
	}
	same := func(a, b Account) bool {
		aliases := slices.Equal(a.Aliases, b.Aliases)
		a.Aliases, b.Aliases = nil, nil
		return aliases && a.ID == b.ID && a.Address == b.Address && a.Name == b.Name && a.Used == b.Used && a.Quota == b.Quota &&
			a.HasPassword == b.HasPassword && a.Suspended == b.Suspended && a.CreatedAt.Equal(b.CreatedAt)
	}
	for _, test := range []struct {
		domain string
		after  uint64
		limit  int
		want   []Account
	}{
		{"", 0, 10, []Account{ada, other}}, {"", 0, 1, []Account{ada}}, {"", f.account, 10, []Account{other}},
		{"example.com", 0, 10, []Account{ada}}, {"example.net", 0, 10, []Account{other}}, {"example.net", bob, 10, nil}, {"example.edu", 0, 10, nil},
	} {
		if list, err := f.Accounts(f.ctx, test.domain, test.after, test.limit); err != nil || !slices.EqualFunc(list, test.want, same) {
			t.Errorf("%d of %q after %d: %+v, %v", test.limit, test.domain, test.after, list, err)
		}
	}
	if a, err := f.Account(f.ctx, f.address("z@example.com")); err != nil || !same(a, other) {
		t.Errorf("by an alias: %+v, %v", a, err)
	}
	if _, err := f.Account(f.ctx, f.address("nobody@example.com")); !errors.Is(err, ErrNotFound) {
		t.Errorf("one that is not there: %v", err)
	}
	if list, err := f.Identities(f.ctx, bob); err != nil || len(list) != 3 || list[0].Email != "bob@example.net" || list[1].Name != "Bob" {
		t.Errorf("identities: %+v, %v", list, err)
	}
	// All or nothing.
	if _, err := f.AddAccount(f.ctx, NewAccount{Address: f.address("eve@example.com"), Aliases: []address.Address{f.address("ada@example.com")}}); !errors.Is(err, ErrExists) {
		t.Errorf("with an alias of another: %v", err)
	}
	if _, err := f.FindAccount(f.ctx, f.address("eve@example.com")); !errors.Is(err, ErrNotFound) {
		t.Errorf("half an account: %v", err)
	}
}

func TestUpdateAccount(t *testing.T) {
	f := newFixture(t)
	ada := f.address("ada@example.com")
	// Each step changes only what it names.
	for _, test := range []struct {
		change AccountUpdate
		name   string
		quota  int64
		hash   string
	}{
		{AccountUpdate{}, "", 0, ""},
		{AccountUpdate{Name: new("Ada"), PasswordHash: new("h1")}, "Ada", 0, "h1"},
		{AccountUpdate{Quota: new(int64(7))}, "Ada", 7, "h1"},
		{AccountUpdate{Suspended: new(true)}, "Ada", 7, ""},
		{AccountUpdate{Suspended: new(true)}, "Ada", 7, ""},
		{AccountUpdate{Suspended: new(false), Quota: new(int64(0))}, "Ada", 0, "h1"},
		{AccountUpdate{PasswordHash: new("")}, "Ada", 0, ""},
	} {
		if err := f.UpdateAccount(f.ctx, f.account, test.change); err != nil {
			t.Fatal(err)
		}
		a, err := f.Account(f.ctx, ada)
		if err != nil || a.Name != test.name || a.Quota != test.quota || test.change.Suspended != nil && a.Suspended != *test.change.Suspended {
			t.Errorf("after %+v: %+v, %v", test.change, a, err)
		}
		if c, err := f.Login(f.ctx, "ada", "example.com"); err != nil || c.PasswordHash != test.hash {
			t.Errorf("after %+v: the hash %q, %v", test.change, c.PasswordHash, err)
		}
	}
	if err := f.UpdateAccount(f.ctx, f.account+1, AccountUpdate{Name: new("x")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("one that is not there: %v", err)
	}
}

func TestRemoveAddress(t *testing.T) {
	f := newFixture(t)
	for _, alias := range []string{"info@example.com", "sales@example.com"} {
		if err := f.AddAddress(f.ctx, f.account, f.address(alias)); err != nil {
			t.Fatal(err)
		}
	}
	f.forward("sales@example.com", "bob@example.org")
	if err := f.KeepForwarded(f.ctx, f.address("sales@example.com"), false); err != nil {
		t.Fatal(err)
	}
	since, err := f.State(f.ctx, f.account)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		alias string
		want  error
		// route is where its mail goes after that.
		route string
	}{
		{"ada@example.com", ErrInvalid, "ada@example.com"},
		{"nobody@example.com", ErrNotFound, ErrNotFound.Error()},
		{"info@example.com", nil, ErrNotFound.Error()},
		{"info@example.com", ErrNotFound, ErrNotFound.Error()},
		{"sales@example.com", nil, "sales>bob@example.org"},
	} {
		if err := f.RemoveAddress(f.ctx, f.account, f.address(test.alias)); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", test.alias, err)
		}
		if got := f.routeText(test.alias, 0, false); got != test.route {
			t.Errorf("%s goes to %s", test.alias, got)
		}
	}
	if list, err := f.Identities(f.ctx, f.account); err != nil || len(list) != 1 || list[0].Email != "ada@example.com" {
		t.Errorf("identities: %+v, %v", list, err)
	}
	if changes, err := f.Changes(f.ctx, f.account, KindIdentity, since, 10); err != nil || len(changes.Destroyed) != 2 {
		t.Errorf("a client hears of %+v, %v", changes, err)
	}
}

// An account that is removed is gone at once for everybody, and its rows and files follow.
func TestRemoveAccount(t *testing.T) {
	f := newFixture(t)
	ada := f.address("ada@example.com")
	bob := f.addAccount("bob@example.com", 0)
	if err := f.AddAddress(f.ctx, f.account, f.address("info@example.com")); err != nil {
		t.Fatal(err)
	}
	f.forward("ada@example.com", "ada@example.org")
	archive, junk := f.mailbox(f.account, RoleArchive), f.mailbox(f.account, RoleJunk)
	own, shared, deleted := f.put(hamText(1)), f.put(hamText(2)), f.put(hamText(3))
	f.add(f.account, own, f.inbox, archive)
	f.add(f.account, shared, f.inbox)
	f.add(f.account, deleted, f.inbox, archive)
	f.add(f.account, f.put(spamText(1)), junk)
	spam := f.add(f.account, f.put(spamText(2)), f.inbox)
	f.update(Update{ID: spam, ReplaceMailboxes: true, AddMailboxes: []uint64{junk}})
	f.learnAll(false)
	f.update(Update{ID: spam, ReplaceMailboxes: true, AddMailboxes: []uint64{f.inbox}})
	kept := f.add(bob, shared, f.mailbox(bob, RoleInbox))
	for mailbox, uid := range map[uint64]uint32{f.inbox: 3, archive: 2} {
		var uids uidset.Set
		uids.Add(uid)
		if _, err := f.ChangeMailboxFlags(f.ctx, f.account, mailbox, uids, MailboxFlags{AddDeleted: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Upload(f.ctx, f.account, f.spool("a file")); err != nil {
		t.Fatal(err)
	}
	_, old := f.send(NewOutgoing{Account: f.account, Content: f.spool("old"), Sender: "ada@example.com", Recipients: to("old@example.org")})
	f.finish(all(f.deliveries(old...)[0], Delivered, "250"))
	if _, err := f.RemoveOldOutgoing(f.ctx, f.clock.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	sent, waiting := f.submit(time.Time{}, "eve@example.org")

	if err := f.RemoveAccount(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	_, loginErr := f.FindAccount(f.ctx, ada)
	_, deliverErr := f.Deliver(f.ctx, Route{Accounts: []uint64{bob, f.account}}, RoleInbox, f.spool("late"), f.clock, nil)
	for what, err := range map[string]error{
		"its address":              loginErr,
		"mail that was on its way": deliverErr,
		"a client with it open":    f.ChangeFlags(f.ctx, f.account, []uint64{spam}, FlagChange{Add: Seen}),
		"a new alias":              f.AddAddress(f.ctx, f.account, f.address("new@example.com")),
		"another password":         f.UpdateAccount(f.ctx, f.account, AccountUpdate{PasswordHash: new("x")}),
		"removing it again":        f.RemoveAccount(f.ctx, f.account),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, addr := range []string{"ada@example.com", "info@example.com"} {
		if got := f.routeText(addr, 0, false); got != ErrNotFound.Error() {
			t.Errorf("mail for %s goes to %s", addr, got)
		}
	}
	// Somebody else can have the address before the mail is gone.
	again := f.addAccount("ada@example.com", 0)

	for turns := 0; ; turns++ {
		worked, err := f.EmptyRemovedAccount(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !worked {
			break
		}
		if turns > 20 {
			t.Fatal("it never ends")
		}
	}
	schema := "DATABASE()"
	if f.dialect.Postgres() {
		schema = "current_schema()"
	}
	rows, err := f.db.Query("SELECT table_name FROM information_schema.columns WHERE table_schema = " + schema + " AND column_name = 'account_id'")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	if err := scanAll(rows, func() error {
		var table string
		err := rows.Scan(&table)
		tables = append(tables, table)
		return err
	}); err != nil || len(tables) < 10 {
		t.Fatal(tables, err)
	}
	for _, table := range tables {
		if table == "segments" {
			// Of the blob store: they go when their blobs have gone.
			continue
		}
		var n int
		if err := f.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE account_id = ?", f.account).Scan(&n); err != nil || n > 0 {
			t.Errorf("%s has %d rows of it, %v", table, n, err)
		}
	}
	if err := f.db.QueryRow("SELECT id FROM accounts WHERE id = ?", f.account).Scan(new(uint64)); err == nil {
		t.Error("the account is still there")
	}

	// What it sent goes out, and what others have stays.
	if d := f.deliveries(waiting...); len(d) != 1 || d[0].Outgoing != sent {
		t.Errorf("waiting to go out: %+v", d)
	}
	f.clock = f.clock.Add(blobGrace + time.Minute)
	if _, err := f.RemoveUnusedBlobs(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.onDisk(own.ID) || f.onDisk(deleted.ID) || !f.onDisk(shared.ID) {
		t.Errorf("on the disk: own %v, deleted %v, shared %v", f.onDisk(own.ID), f.onDisk(deleted.ID), f.onDisk(shared.ID))
	}
	if text, err := f.read(bob, kept); err != nil || text != hamText(2) {
		t.Errorf("of another account: %q, %v", text, err)
	}
	f.account = again
	f.check()
}

func TestSetForwards(t *testing.T) {
	f := newFixture(t)
	if err := f.AddAddress(f.ctx, f.account, f.address("info@example.com")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		from, to string
		keep     *bool
		want     error
		route    string
	}{
		{"info@example.com", "eve@example.org bob@example.org bob@example.org", nil, nil, "ada@example.com info>bob@example.org,eve@example.org"},
		{"info@example.com", "eve@example.org", new(false), nil, "info>eve@example.org"},
		{"info@example.com", "INFO@example.com", nil, ErrLoop, "info>eve@example.org"},
		{"info@example.com", "", nil, ErrInvalid, "info>eve@example.org"},
		{"info@example.com", "x@example.org", new(true), nil, "ada@example.com info>x@example.org"},
		{"sales@example.com", "bob@example.org", new(true), ErrInvalid, ErrNotFound.Error()},
		{"sales@example.com", "bob@example.org", nil, nil, "sales>bob@example.org"},
		{"sales@example.com", "Ada@example.com", new(false), nil, "ada@example.com"},
		{"sales@example.edu", "bob@example.org", nil, ErrNotFound, ErrNoDomain.Error()},
	} {
		var to []address.Address
		for _, text := range strings.Fields(test.to) {
			a, err := address.ParseRemote(text)
			if err != nil {
				t.Fatal(err)
			}
			to = append(to, a)
		}
		if err := f.SetForwards(f.ctx, f.address(test.from), to, test.keep); !errors.Is(err, test.want) {
			t.Errorf("%s to %q: %v", test.from, test.to, err)
		}
		if got := f.routeText(test.from, 0, false); got != test.route {
			t.Errorf("%s to %q goes to %s", test.from, test.to, got)
		}
	}
	if one, err := f.Forwarding(f.ctx, f.address("info@example.com")); err != nil || !one.Keep || len(one.To) != 1 {
		t.Errorf("one of them: %+v, %v", one, err)
	}
	for _, test := range []struct {
		from, route string
	}{{"info@example.com", "ada@example.com"}, {"sales@example.com", ErrNotFound.Error()}} {
		if err := f.RemoveForwards(f.ctx, f.address(test.from)); err != nil {
			t.Errorf("%s: %v", test.from, err)
		}
		if got := f.routeText(test.from, 0, false); got != test.route {
			t.Errorf("%s goes to %s", test.from, got)
		}
		if err := f.RemoveForwards(f.ctx, f.address(test.from)); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s again: %v", test.from, err)
		}
		if _, err := f.Forwarding(f.ctx, f.address(test.from)); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", test.from, err)
		}
	}
}

// A new key waits until it is in DNS, and an old one stops before it leaves.
func TestChangeKeys(t *testing.T) {
	f := newFixture(t)
	signer := ed25519.NewKeyFromSeed(make([]byte, 32))
	signing := func() string {
		t.Helper()
		keys, err := f.DKIMKeys(f.ctx, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		for _, key := range keys {
			list = append(list, key.Selector)
		}
		return strings.Join(list, " ")
	}
	add := func(selector string, signs bool) error {
		return f.AddDKIMKey(f.ctx, arc.Key{Domain: "example.com", Selector: selector, Signer: signer}, signs)
	}
	if err := errors.Join(add("old", true), add("new", false)); err != nil {
		t.Fatal(err)
	}
	if err := add("new", true); !errors.Is(err, ErrExists) {
		t.Errorf("twice: %v", err)
	}
	if got := signing(); got != "old" {
		t.Errorf("at first %s", got)
	}
	if err := errors.Join(f.SetDKIMKeySigns(f.ctx, "example.com", "new", true), f.SetDKIMKeySigns(f.ctx, "example.com", "old", false)); err != nil {
		t.Fatal(err)
	}
	if got := signing(); got != "new" {
		t.Errorf("then %s", got)
	}
	if all, err := f.AllDKIMKeys(f.ctx, "example.com"); err != nil || len(all) != 2 || all[0].Signs || !all[1].Signs || !all[0].CreatedAt.Equal(f.clock) {
		t.Errorf("all: %+v, %v", all, err)
	}
	if err := f.RemoveDKIMKey(f.ctx, "example.com", "old"); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"removing one that is gone":   f.RemoveDKIMKey(f.ctx, "example.com", "old"),
		"using one that is gone":      f.SetDKIMKeySigns(f.ctx, "example.com", "old", true),
		"removing one of nobody here": f.RemoveDKIMKey(f.ctx, "example.org", "new"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestAPIKeys(t *testing.T) {
	f := newFixture(t)
	key, err := f.AddAPIKey(f.ctx, "panel")
	if err != nil || !strings.HasPrefix(key, apiKeyPrefix) || len(key) < 50 {
		t.Fatalf("%q, %v", key, err)
	}
	for name, want := range map[string]error{"panel": ErrExists, "": ErrInvalid, "a\nb": ErrInvalid, strings.Repeat("x", 65): ErrInvalid} {
		if _, err := f.AddAPIKey(f.ctx, name); !errors.Is(err, want) {
			t.Errorf("the name %q: %v", name, err)
		}
	}
	used := func() time.Time {
		t.Helper()
		list, err := f.APIKeys(f.ctx)
		if err != nil || len(list) != 1 || list[0].Name != "panel" {
			t.Fatalf("%+v, %v", list, err)
		}
		return list[0].LastUsedAt
	}
	if !used().IsZero() {
		t.Errorf("used at %v", used())
	}
	first := f.clock
	for _, step := range []struct {
		later time.Duration
		want  time.Duration
	}{{0, 0}, {time.Minute, 0}, {2 * time.Hour, 2 * time.Hour}} {
		f.clock = first.Add(step.later)
		if name, err := f.CheckAPIKey(f.ctx, key); name != "panel" || err != nil {
			t.Errorf("%q, %v", name, err)
		}
		if got := used().Sub(first); got != step.want {
			t.Errorf("used at %v after %v", got, step.later)
		}
	}
	for _, wrong := range []string{"", "misiv_", strings.ToUpper(key), key + "x"} {
		if _, err := f.CheckAPIKey(f.ctx, wrong); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", wrong, err)
		}
	}
	if err := f.RemoveAPIKey(f.ctx, "panel"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckAPIKey(f.ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("after it was removed: %v", err)
	}
	if err := f.RemoveAPIKey(f.ctx, "panel"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing it again: %v", err)
	}
}
