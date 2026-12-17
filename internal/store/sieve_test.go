// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

func TestSieveScripts(t *testing.T) {
	f := newFixture(t)
	other := f.addAccount("grace@example.com", 0)
	before := must(f.State(f.ctx, f.account))
	first := must(f.AddSieveScript(f.ctx, f.account, "first", []byte("keep;")))
	second := must(f.AddSieveScript(f.ctx, f.account, "second", []byte("discard;")))
	if _, err := f.AddSieveScript(f.ctx, f.account, "first", []byte("stop;")); !errors.Is(err, ErrExists) {
		t.Errorf("same name: %v", err)
	}
	if _, err := f.AddSieveScript(f.ctx, f.account, "", []byte("stop;")); !errors.Is(err, ErrInvalid) {
		t.Errorf("no name: %v", err)
	}
	others := must(f.AddSieveScript(f.ctx, other, "first", []byte("stop;")))
	if _, kinds, err := f.ChangedSince(f.ctx, f.account, before); err != nil || !slices.Equal(kinds, []Kind{KindSieve}) {
		t.Errorf("changed: %v %v", kinds, err)
	}
	if c := must(f.Changes(f.ctx, f.account, KindSieve, before, 10)); !slices.Equal(c.Created, []uint64{first, second}) {
		t.Errorf("changes %+v", c)
	}

	if _, err := f.ActiveSieveScript(f.ctx, f.account); !errors.Is(err, ErrNotFound) {
		t.Errorf("active at first: %v", err)
	}
	if err := f.ActivateSieveScript(f.ctx, f.account, first); err != nil {
		t.Fatal(err)
	}
	if found := must(f.lookUp(f.ctx, f.address("ada@example.com"))); !found.sieve {
		t.Error("the lookup does not see the script")
	}
	if err := f.ActivateSieveScript(f.ctx, f.account, second); err != nil {
		t.Fatal(err)
	}
	active := must(f.ActiveSieveScript(f.ctx, f.account))
	if active.ID != second || string(active.Content) != "discard;" || active.Hash != sha256.Sum256([]byte("discard;")) {
		t.Errorf("active %+v", active)
	}
	if err := f.DestroySieveScript(f.ctx, f.account, second); !errors.Is(err, ErrActive) {
		t.Errorf("destroy the active one: %v", err)
	}
	if err := f.ActivateSieveScript(f.ctx, f.account, others); !errors.Is(err, ErrNotFound) {
		t.Errorf("activate one of another account: %v", err)
	}

	mid := must(f.State(f.ctx, f.account))
	if err := f.UpdateSieveScript(f.ctx, f.account, first, "renamed", []byte("stop;")); err != nil {
		t.Fatal(err)
	}
	if err := f.UpdateSieveScript(f.ctx, f.account, first, "second", nil); !errors.Is(err, ErrExists) {
		t.Errorf("rename to a name that is taken: %v", err)
	}
	if sc := must(f.SieveScriptNamed(f.ctx, f.account, "renamed")); sc.ID != first || string(sc.Content) != "stop;" || sc.Active {
		t.Errorf("renamed %+v", sc)
	}
	list := must(f.SieveScripts(f.ctx, f.account))
	if len(list) != 2 || list[0].Name != "renamed" || list[1].Name != "second" || !list[1].Active || list[0].Content != nil {
		t.Errorf("list %+v", list)
	}

	// The content is a blob of the account.
	file := must(f.OpenBlob(f.ctx, f.account, active.Hash))
	if b := must(io.ReadAll(file)); string(b) != "discard;" {
		t.Errorf("blob %q", b)
	}
	file.Close()
	if _, err := f.OpenBlob(f.ctx, other, active.Hash); !errors.Is(err, ErrNotFound) {
		t.Errorf("blob of another account: %v", err)
	}

	if err := f.ActivateSieveScript(f.ctx, f.account, 0); err != nil {
		t.Fatal(err)
	}
	if found := must(f.lookUp(f.ctx, f.address("ada@example.com"))); found.sieve {
		t.Error("the lookup still sees a script")
	}
	if err := f.DestroySieveScript(f.ctx, f.account, second); err != nil {
		t.Fatal(err)
	}
	c := must(f.Changes(f.ctx, f.account, KindSieve, mid, 10))
	if !slices.Equal(c.Updated, []uint64{first}) || !slices.Equal(c.Destroyed, []uint64{second}) {
		t.Errorf("changes %+v", c)
	}
	if _, err := f.SieveScript(f.ctx, f.account, second); !errors.Is(err, ErrNotFound) {
		t.Errorf("destroyed: %v", err)
	}
}

func TestSievePlaces(t *testing.T) {
	f := newFixture(t)
	grace := f.addAccount("grace@example.com", 0)
	lists := must(f.AddMailbox(f.ctx, f.account, NewMailbox{Name: "Lists"}))
	inbox := f.mailbox(f.account, RoleInbox)
	to := must(f.Route(f.ctx, f.address("ada@example.com"), 0, false))
	to.Add(must(f.Route(f.ctx, f.address("grace@example.com"), 0, false)))
	key := blob.ID(sha256.Sum256([]byte("dup")))
	to.Places = map[uint64]Placement{
		f.account: {Keep: true, Mailboxes: []uint64{lists, 9999}, Flags: Seen, Keywords: []string{"$Work"}},
		grace:     {Discard: true},
	}
	to.Actions = []SieveAction{{Account: grace, Action: []byte(`{"reject": "no"}`)}}
	to.Seen = []SieveSeen{{Account: f.account, Hash: key, Until: f.clock.Add(time.Hour)}}
	before := must(f.State(f.ctx, grace))
	f.arrive(to, "Subject: x\r\n\r\nHello\r\n")
	if got := f.describe(lists); !reflect.DeepEqual(got, map[uint32]string{1: "0001 $work"}) {
		t.Errorf("lists %v", got)
	}
	if got := f.describe(inbox); !reflect.DeepEqual(got, map[uint32]string{1: "0001 $work"}) {
		t.Errorf("inbox %v", got)
	}
	if after := must(f.State(f.ctx, grace)); after.ModSeq != before.ModSeq {
		t.Error("grace got the message she discarded")
	}
	var actions int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM sieve_actions WHERE account_id = ?", grace).Scan(&actions); err != nil || actions != 1 {
		t.Errorf("actions %d %v", actions, err)
	}
	if !must(f.SieveSeenBefore(f.ctx, f.account, key)) || must(f.SieveSeenBefore(f.ctx, grace, key)) {
		t.Error("the duplicate key is not remembered")
	}
	if !must(f.FirstSieve(f.ctx, grace, key, f.clock.Add(time.Hour))) || must(f.FirstSieve(f.ctx, grace, key, f.clock.Add(time.Hour))) {
		t.Error("FirstSieve")
	}
}
