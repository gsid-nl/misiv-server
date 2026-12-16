// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestQuery(t *testing.T) {
	f := newFixture(t)
	archive := f.mailbox(f.account, RoleArchive)
	start := f.clock
	// Five threads (t0 to t4) of two messages: 0 and 5, 1 and 6, and so on.
	var ids []uint64
	for i := range 10 {
		mailboxes := []uint64{f.inbox}
		if i%2 == 1 {
			mailboxes = append(mailboxes, archive)
		}
		attachment := ""
		if i == 3 {
			attachment = "Content-Type: application/pdf\r\n"
		}
		added := must(f.AddMessage(f.ctx, f.account, NewMessage{
			Content: f.spool(fmt.Sprintf("From: Person %d <p%d@example.org>\r\nTo: 100%%_sure <x@example.com>\r\nSubject: t%d Über café\r\nDate: Tue, %d Dec 2026 12:00:00 +0000\r\nMessage-ID: <%d>\r\nReferences: <t%d>\r\n%s\r\n%s",
				i, i, i%5, 20-i, i, i%5, attachment, string(make([]byte, i*10)))),
			Mailboxes: mailboxes, ReceivedAt: start.Add(time.Duration(i) * time.Hour), Flags: Flags(i % 3 & 1), Keywords: []string{fmt.Sprintf("k%d", i%2), "a_b"},
		}))
		ids = append(ids, added.ID)
	}
	if _, err := f.Deliver(f.ctx, Route{Accounts: []uint64{f.addAccount("grace@example.com", 0)}}, RoleInbox, f.spool("Subject: t0\r\n\r\n"), start, nil); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	and := func(list ...Filter) Filter { return Operator{"AND", list} }
	inbox := Condition{Mailbox: f.inbox}
	for name, test := range map[string]struct {
		q     Query
		want  []int
		total int
	}{
		"all":              {Query{}, []int{9, 8, 7, 6, 5, 4, 3, 2, 1, 0}, 10},
		"mailbox":          {Query{Filter: Condition{Mailbox: archive}}, []int{9, 7, 5, 3, 1}, 5},
		"page":             {Query{Filter: inbox, Position: 2, Limit: 3}, []int{7, 6, 5}, 10},
		"from the end":     {Query{Filter: inbox, Position: -2}, []int{1, 0}, 10},
		"far from the end": {Query{Filter: inbox, Position: -20, Limit: 1}, []int{9}, 10},
		"past the end":     {Query{Filter: inbox, Position: 20}, nil, 10},
		"oldest first":     {Query{Filter: inbox, Sort: []SortKey{{By: "receivedAt"}}, Limit: 2}, []int{0, 1}, 10},
		"sent":             {Query{Filter: inbox, Sort: []SortKey{{By: "sentAt"}}, Limit: 2}, []int{9, 8}, 10},
		"size":             {Query{Sort: []SortKey{{By: "size"}}, Limit: 1}, []int{0}, 10},
		"subject, from":    {Query{Sort: []SortKey{{By: "subject"}, {By: "from", Descending: true}}, Limit: 3}, []int{5, 0, 6}, 10},
		"keyword first":    {Query{Filter: inbox, Sort: []SortKey{{By: "hasKeyword", Keyword: "k0", Descending: true}, {By: "receivedAt"}}, Limit: 6}, []int{0, 2, 4, 6, 8, 1}, 10},
		"threads":          {Query{Filter: inbox, CollapseThreads: true}, []int{9, 8, 7, 6, 5}, 5},
		"threads, page":    {Query{Filter: inbox, CollapseThreads: true, Position: 3, Limit: 1}, []int{6}, 5},
		"threads, oldest":  {Query{CollapseThreads: true, Sort: []SortKey{{By: "receivedAt"}}, Limit: 2}, []int{0, 1}, 5},
		"anchor":           {Query{Filter: inbox, Anchor: ids[6], Limit: 2}, []int{6, 5}, 10},
		"anchor before":    {Query{Filter: inbox, Anchor: ids[6], AnchorOffset: -1, Limit: 2}, []int{7, 6}, 10},
		"anchor to start":  {Query{Filter: inbox, Anchor: ids[8], AnchorOffset: -5, Limit: 1}, []int{9}, 10},
		"anchor, threads":  {Query{Filter: inbox, CollapseThreads: true, Anchor: ids[6], AnchorOffset: 1, Limit: 5}, []int{5}, 5},
		"no limit":         {Query{Filter: inbox, Limit: -1}, nil, 10},
		"before":           {Query{Filter: Condition{Before: start.Add(2 * time.Hour)}}, []int{1, 0}, 2},
		"after":            {Query{Filter: and(inbox, Condition{After: start.Add(8 * time.Hour)})}, []int{9, 8}, 2},
		"keyword":          {Query{Filter: and(inbox, Condition{HasKeyword: "K1", NotKeyword: "$seen"})}, []int{9, 5, 3}, 3},
		"keyword with _":   {Query{Filter: Condition{HasKeyword: "axb"}}, nil, 0},
		"seen":             {Query{Filter: Condition{Mailbox: f.inbox, HasKeyword: "$seen"}}, []int{7, 4, 1}, 3},
		"from, subject":    {Query{Filter: Condition{From: "person p3", Subject: "cafe"}}, []int{3}, 1},
		"text":             {Query{Filter: Condition{Text: `uber "Person 4"`}}, []int{4}, 1},
		"text with %":      {Query{Filter: Condition{To: "100%_s"}, Limit: 1}, []int{9}, 10},
		"not with %":       {Query{Filter: Condition{To: "1%sure"}}, nil, 0},
		"attachment":       {Query{Filter: Condition{HasAttachment: &yes}}, []int{3}, 1},
		"no attachment":    {Query{Filter: Condition{HasAttachment: &no, Mailbox: archive}}, []int{9, 7, 5, 1}, 4},
		"large":            {Query{Filter: and(inbox, Condition{MinSize: 240})}, []int{9, 8}, 2},
		"small":            {Query{Filter: Condition{SmallerThan: 190}}, []int{2, 1, 0}, 3},
		"elsewhere":        {Query{Filter: Condition{NotMailboxes: []uint64{f.inbox}}}, []int{9, 7, 5, 3, 1}, 5},
		"or":               {Query{Filter: Operator{"OR", []Filter{Condition{Subject: "t1"}, Condition{Mailbox: archive, From: "p3"}}}}, []int{6, 3, 1}, 3},
		"not":              {Query{Filter: and(inbox, Operator{"NOT", []Filter{Condition{Mailbox: archive}, Condition{Subject: "t2"}}})}, []int{8, 6, 4, 0}, 4},
		"two mailboxes":    {Query{Filter: and(inbox, Condition{Mailbox: archive, Subject: "t4"})}, []int{9}, 1},
		"thread all":       {Query{Filter: Condition{AllInThreadHave: "a_b"}, Limit: 1}, []int{9}, 10},
		"thread some":      {Query{Filter: Condition{SomeInThreadHave: "$seen"}}, []int{9, 7, 6, 4, 2, 1}, 6},
		"thread none":      {Query{Filter: and(inbox, Condition{NoneInThreadHave: "$seen"})}, []int{8, 5, 3, 0}, 4},
		"nothing":          {Query{Filter: Operator{"OR", nil}}, nil, 0},
	} {
		if test.q.Limit == 0 {
			test.q.Limit = 100
		}
		test.q.CountTotal = true
		result, err := f.Query(f.ctx, f.account, test.q)
		var got []int
		for _, id := range result.IDs {
			got = append(got, slices.Index(ids, id))
		}
		if err != nil || !reflect.DeepEqual(got, test.want) || result.Total != test.total {
			t.Errorf("%s: %v of %d, %v; want %v of %d", name, got, result.Total, err, test.want, test.total)
		}
	}
	if _, err := f.Query(f.ctx, f.account, Query{Filter: Condition{Mailbox: archive}, Anchor: ids[0], Limit: 1}); !errors.Is(err, ErrAnchorNotFound) {
		t.Errorf("an anchor that is not there: %v", err)
	}
	if _, err := f.Query(f.ctx, f.addAccount("alan@example.com", 0), Query{Filter: inbox, Limit: 10}); !errors.Is(err, ErrNotFound) {
		t.Errorf("the mailbox of someone else: %v", err)
	}
	archived := func() Mailbox {
		list := must(f.Mailboxes(f.ctx, f.account))
		return list[slices.IndexFunc(list, func(m Mailbox) bool { return m.ID == archive })]
	}
	if m := archived(); m.TotalThreads != 5 || m.UnseenThreads != 5 {
		t.Errorf("%d threads, %d unseen", m.TotalThreads, m.UnseenThreads)
	}
	// The one of the thread that is not in the archive counts as well.
	if _, err := f.UpdateMessages(f.ctx, f.account, []Update{{ID: ids[0], FlagChange: FlagChange{Add: Seen}}, {ID: ids[5], FlagChange: FlagChange{Add: Draft}}}); err != nil {
		t.Fatal(err)
	}
	if m := archived(); m.TotalThreads != 5 || m.UnseenThreads != 4 {
		t.Errorf("after reading one: %d threads, %d unseen", m.TotalThreads, m.UnseenThreads)
	}
}
