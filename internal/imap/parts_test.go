// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

func TestUTF7(t *testing.T) {
	for name, want := range map[string]string{
		"INBOX": "INBOX", "Ça va": "&AMc-a va", "R&D": "R&-D", "日本語": "&ZeVnLIqe-", "a/é/b": "a/&AOk-/b", "😀": "&2D3eAA-", "&é&": "&-&AOk-&-",
	} {
		if got := encodeUTF7(name); got != want {
			t.Errorf("%q is %q, not %q", name, got, want)
		}
		if got, ok := decodeUTF7(want); !ok || got != name {
			t.Errorf("%q is %q, not %q", want, got, name)
		}
	}
	for _, wrong := range []string{"&", "&AOk", "&A-", "&AOkA-", "&2D0-", "&A?A-"} {
		if got, ok := decodeUTF7(wrong); ok {
			t.Errorf("%q is %q", wrong, got)
		}
	}
}

func TestMatches(t *testing.T) {
	for _, test := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "a/b", true}, {"%", "a/b", false}, {"%", "a", true}, {"a/%", "a/b", true}, {"a/%", "a/b/c", false}, {"a/*", "a/b/c", true},
		{"a*c", "a/b/c", true}, {"a%c", "a/b/c", false}, {"%/%", "a/b", true}, {"", "a", false}, {"inbox", "INBOX", true}, {"Inbox/%", "INBOX/a", true},
		{"**", "a", true}, {"*a", "ba", true}, {"*a", "ab", false}, {"a%", "a", true}, {"b", "a", false}, {"%*", "a/b", true}, {"é", "é", true},
	} {
		if got := matches(test.pattern, test.name); got != test.want {
			t.Errorf("%q with %q: %v", test.pattern, test.name, got)
		}
	}
}

func TestTree(t *testing.T) {
	list := newTree([]store.Mailbox{
		{ID: 1, Name: "Projects"}, {ID: 2, Parent: 1, Name: "b"}, {ID: 3, Parent: 2, Name: "c"}, {ID: 4, Parent: 1, Name: "Post in", Role: store.RoleInbox},
		{ID: 5, Parent: 4, Name: "x"}, {ID: 6, Name: "Archive"},
	})
	var paths []string
	for _, n := range list {
		paths = append(paths, n.path)
	}
	if want := []string{"INBOX", "Archive", "INBOX/x", "Projects", "Projects/b", "Projects/b/c"}; !slices.Equal(paths, want) {
		t.Errorf("got %q", paths)
	}
	if n := list.find("inbox/x"); n == nil || n.ID != 5 {
		t.Errorf("found %+v", n)
	}
	if n := list.find("Projects"); n == nil || n.children != 1 {
		t.Errorf("found %+v", n)
	}
}

// The view is compared with a plain list of the UIDs.
func TestView(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		var list []uint32
		v := newView(nil)
		for uid := uint32(1); uid < 60; uid++ {
			if random.IntN(3) > 0 {
				list = append(list, uid)
				v.add(uid)
			}
		}
		var gone uidset.Set
		for _, uid := range list {
			if random.IntN(4) == 0 {
				gone.Add(uid)
			}
		}
		v.remove(gone)
		list = slices.DeleteFunc(list, gone.Has)
		if int(v.count()) != len(list) {
			t.Fatalf("%d messages, not %d", v.count(), len(list))
		}
		for i, uid := range list {
			if v.seq(uid) != uint32(i+1) || v.uid(uint32(i+1)) != uid {
				t.Fatalf("%d is number %d, and number %d is %d, of %v", uid, v.seq(uid), i+1, v.uid(uint32(i+1)), list)
			}
		}
		for uid := range gone.All() {
			if v.seq(uid) != 0 {
				t.Fatalf("%d is still there", uid)
			}
		}
		if len(list) == 0 {
			continue
		}
		first := uint32(random.IntN(len(list)) + 1)
		last := first + uint32(random.IntN(len(list)-int(first)+1))
		seqs := uidset.Set{{First: first, Last: last}}
		if got := v.uids.Intersect(v.cover(seqs)); got.Len() != seqs.Len() || v.seqs(got).String() != seqs.String() || v.seqs(v.cover(seqs)).String() != seqs.String() {
			t.Fatalf("%s is %s of %v", seqs, got, list)
		}
	}
}

func TestPickFields(t *testing.T) {
	header := "Subject: a\r\n b\r\nTo : c\r\nnonsense\r\n folded\r\nX: d\r\nsubject: e\r\n\r\n"
	for _, test := range []struct {
		fields []string
		not    bool
		want   string
	}{
		{[]string{"SUBJECT"}, false, "Subject: a\r\n b\r\nsubject: e\r\n\r\n"},
		{[]string{"to", "x"}, false, "To : c\r\nX: d\r\n\r\n"},
		{[]string{"subject"}, true, "To : c\r\nX: d\r\n\r\n"},
		{[]string{"none"}, false, "\r\n"},
	} {
		if got := string(pickFields([]byte(header), test.fields, test.not)); got != test.want {
			t.Errorf("%v (not %v): %q", test.fields, test.not, got)
		}
	}
}

// Whatever comes in, a command is refused or done, and never breaks the server.
func FuzzParse(f *testing.F) {
	for _, line := range []string{
		`FETCH 1:*,3 (BODY.PEEK[1.2.HEADER.FIELDS (a "b")]<0.5> FLAGS) (CHANGEDSINCE 5)`, `SEARCH OR (1 NOT UID 5:*) HEADER a "b" SINCE 1-Feb-2026`,
		`LIST (SUBSCRIBED) "" ("a" %) RETURN (STATUS (MESSAGES))`, `STORE 1 +FLAGS.SILENT (\Seen $a)`, `SELECT a (QRESYNC (1 2 3:4 (1 2)))`, `CREATE &AOk-`,
	} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, read := range []func(p *parser){
			func(p *parser) { p.numbers(); p.space(); p.items() },
			func(p *parser) { (&searching{parser: p}).keys(false) },
			func(p *parser) { p.resync() },
			func(p *parser) { p.flags(true) },
			func(p *parser) { p.list(func() { p.pattern() }) },
			func(p *parser) { p.dateTime() },
			func(p *parser) { p.date() },
			func(p *parser) { p.statusItems() },
		} {
			c := &conn{server: &server{}, qresync: true, box: &selected{view: newView(uidset.Set{{First: 2, Last: 9}})}, broken: errTimeout}
			p := &parser{c: c, rest: line}
			read(p)
			p.end()
		}
	})
}
