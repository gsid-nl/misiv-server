// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

func TestMailboxFacts(t *testing.T) {
	f := newFixture(t)
	f.deliver("From: Één <a@example.com>\nTo: b@example.com\nCc: c@example.com\nSubject: Re: Lunch\nMessage-ID: <1@x>\nReferences: <2@x> <\"3\"@x>\nDate: Mon, 2 Mar 2026 10:00:00 +0100\n\n")
	f.deliver("Message-ID: <3@x>\nIn-Reply-To: <2@x> <1@x>\n\n")
	f.deliver("References: " + strings.Repeat("<a@b> <c@d> ", 100) + "\n\n")
	const everything = FactSent | FactSize | FactSubject | FactFrom | FactTo | FactCc | FactReplyIDs
	all := uidset.Set{{First: 1, Last: 1000}}
	facts := func(uids uidset.Set, what Fact) []Facts {
		return must(f.MailboxFacts(f.ctx, f.account, f.inbox, uids, what))
	}

	got := facts(all, everything)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	first, received := got[0], got[0].Received
	sent := time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC).UnixMilli()
	if first.UID != 1 || first.Sent != sent || first.Size == 0 || first.Subject != "re: lunch" || first.From != "een <a@example.com>" || first.To != "b@example.com" || first.Cc != "c@example.com" {
		t.Errorf("got %+v", first)
	}
	if ids := got[1].ReplyIDs; len(first.ReplyIDs) != 3 || len(ids) != 2 || ids[0] != first.ReplyIDs[2] || ids[1] != first.ReplyIDs[1] || got[1].Sent != got[1].Received {
		t.Errorf("got %+v and %+v", first, got[1])
	}
	if ids := got[2].ReplyIDs; len(ids) != 1+maxReplyIDs || ids[0] != 0 || ids[1] == ids[2] || ids[1] != ids[3] {
		t.Errorf("got %+v", got[2])
	}
	if only := facts(all, FactSubject); !reflect.DeepEqual(only[0], Facts{UID: 1, Received: received, Sent: received, Subject: "re: lunch"}) {
		t.Errorf("only the subject: %+v", only[0])
	}
	if list := facts(nil, everything); list != nil {
		t.Errorf("of nothing: %+v", list)
	}
	if list, err := f.MailboxFacts(f.ctx, f.addAccount("grace@example.com", 0), f.inbox, all, everything); err != nil || len(list) != 0 {
		t.Errorf("of another account: %+v, %v", list, err)
	}

	// With \Deleted it is all the same.
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 1, Last: 2}}, MailboxFlags{AddDeleted: true}))
	if list := facts(all, everything); !reflect.DeepEqual(list, got) {
		t.Errorf("with \\Deleted:\n got %+v\nwant %+v", list, got)
	}
	must(f.ChangeMailboxFlags(f.ctx, f.account, f.inbox, uidset.Set{{First: 1, Last: 1}}, MailboxFlags{RemoveDeleted: true}))

	// Messages from before this was kept.
	if _, err := f.db.Exec("UPDATE blobs SET content_version = 2"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("UPDATE messages SET reply_ids = ''"); err != nil {
		t.Fatal(err)
	}
	if list := facts(all, FactReplyIDs); len(list) != 3 || list[0].ReplyIDs != nil || len(list[1].ReplyIDs) != 2 {
		t.Errorf("before they are read again: %+v", list)
	}
	if _, _, err := f.ReadOldMessages(f.ctx, blob.ID{}); err != nil {
		t.Fatal(err)
	}
	if list := facts(all, everything); !reflect.DeepEqual(list, got) {
		t.Errorf("read again:\n got %+v\nwant %+v", list, got)
	}

	// More ranges than go in one statement.
	for len(facts(all, 0)) < 500 {
		must(f.CopyMessages(f.ctx, f.account, f.inbox, AllUIDs, f.inbox, false))
	}
	var odd uidset.Set
	for uid := uint32(1); uid < 500; uid += 2 {
		odd.Add(uid)
	}
	list := facts(odd, FactFrom)
	if len(list) != odd.Len() {
		t.Fatalf("%d messages, not %d", len(list), odd.Len())
	}
	for i, one := range list {
		if one.UID != uint32(2*i+1) {
			t.Fatalf("message %d is %d", i, one.UID)
		}
	}
}
