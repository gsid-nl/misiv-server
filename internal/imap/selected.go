// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// selected is the mailbox that is open, as far as the client knows it.
type selected struct {
	id          uint64
	uidValidity uint32
	readOnly    bool
	view        view
	// state is the MODSEQ of the account up to which the client knows everything in this
	// mailbox, but for pending: the UIDs that are gone, which it could not be told yet.
	state   uint64
	pending uidset.Set
	// keywords are those that the client heard of, besides knownFlags.
	keywords []string
	// own are messages that the client put here itself in this command.
	own uidset.Set
}

// messageFlags are flags as a client writes them.
type messageFlags struct {
	flags    store.Flags
	keywords []string
	deleted  bool
}

var systemFlags = []struct {
	name string
	flag store.Flags
}{{"Answered", store.Answered}, {"Flagged", store.Flagged}, {"Seen", store.Seen}, {"Draft", store.Draft}}

// usualKeywords are the keywords that programs know, as they write them: the store has them
// in lower case, and some programs look at the difference.
var usualKeywords = []string{
	"$Forwarded", "$MDNSent", "$Junk", "$NotJunk", "$Phishing", "$Important", "$Submitted", "$SubmitPending", "$HasAttachment", "$HasNoAttachment",
	"Junk", "NonJunk", "NotJunk",
}

var spelling = func() map[string]string {
	known := map[string]string{}
	for _, k := range usualKeywords {
		known[strings.ToLower(k)] = k
	}
	return known
}()

func usualSpelling(keyword string) string {
	if usual, ok := spelling[keyword]; ok {
		return usual
	}
	return keyword
}

// knownFlags is what SELECT says there can be.
const knownFlags = `\Answered \Flagged \Deleted \Seen \Draft $Forwarded $MDNSent $Junk $NotJunk`

var knownKeywords = strings.Fields(strings.ToLower(knownFlags))

// maxKeywords is how many keywords of a mailbox a client hears of before they are used.
const maxKeywords = 500

// keywordsOf gives the keywords that messages have, each once, but for knownFlags.
func keywordsOf(list []store.MailboxMessage) []string {
	var found []string
	for i := range list {
		for _, k := range list[i].Keywords {
			if len(found) < maxKeywords && !slices.Contains(found, k) && !slices.Contains(knownKeywords, k) {
				found = append(found, k)
			}
		}
	}
	return found
}

// tellKeywords tells which flags there are, when a message has a keyword the client did not
// hear of yet. SELECT would have to look at all messages for that.
func (c *conn) tellKeywords(keywords []string) {
	known := len(c.box.keywords)
	for _, k := range keywords {
		if len(c.box.keywords) < maxKeywords && !slices.Contains(c.box.keywords, k) {
			c.box.keywords = append(c.box.keywords, k)
		}
	}
	if len(c.box.keywords) == known {
		return
	}
	c.out = append(c.out, "* FLAGS ("+knownFlags...)
	for _, k := range c.box.keywords {
		c.out = append(append(c.out, ' '), usualSpelling(k)...)
	}
	c.out = append(c.out, ")\r\n"...)
}

// appendFlags writes the flags of a message.
func appendFlags(out []byte, m *store.MailboxMessage) []byte {
	out = append(out, "FLAGS ("...)
	from := len(out)
	add := func(prefix, name string) {
		if len(out) > from {
			out = append(out, ' ')
		}
		out = append(append(out, prefix...), name...)
	}
	for _, f := range systemFlags {
		if m.Flags&f.flag != 0 {
			add(`\`, f.name)
		}
	}
	if m.Deleted {
		add(`\`, "Deleted")
	}
	for _, k := range m.Keywords {
		add("", usualSpelling(k))
	}
	return append(out, ')')
}

// tellModSeqs begins with telling the MODSEQ of messages, because the client uses them (RFC
// 7162, 3.1). One that did not ask for it before hears first from where to count.
func (c *conn) tellModSeqs(ctx context.Context) error {
	if c.condstore {
		return nil
	}
	if c.box != nil {
		highest, err := c.Store.HighestModSeq(ctx, c.user.Account, c.box.id)
		if errors.Is(err, store.ErrNotFound) {
			return errMailboxGone
		}
		if err != nil {
			return err
		}
		c.out = fmt.Appendf(c.out, "* OK [HIGHESTMODSEQ %d] The last change\r\n", min(highest, c.box.state))
	}
	c.condstore = true
	return nil
}

// tellFlags says what the flags of a message are, without being asked.
func (c *conn) tellFlags(seq uint32, m *store.MailboxMessage) error {
	c.out = fmt.Appendf(c.out, "* %d FETCH (UID %d ", seq, m.UID)
	c.out = appendFlags(c.out, m)
	if c.condstore {
		c.out = fmt.Appendf(c.out, " MODSEQ (%d)", m.ModSeq)
	}
	c.out = append(c.out, ")\r\n"...)
	return c.flushIfFull()
}

// update tells the client what changed in the mailbox since the last time. It only looks when
// something changed in the account, or always with force. Without expunges it keeps for later
// what is gone, because the numbers of the messages must stay the same now.
//
// After NOTIFY it only tells what the client wants to hear.
func (c *conn) update(ctx context.Context, expunges, force bool) error {
	if c.notifying.silent() {
		c.mu.Lock()
		c.changed = false
		c.mu.Unlock()
		return nil
	}
	return c.look(ctx, expunges, force)
}

// look is update, whatever the client said with NOTIFY.
func (c *conn) look(ctx context.Context, expunges, force bool) error {
	c.mu.Lock()
	changed := c.changed
	c.changed = false
	c.mu.Unlock()
	box := c.box
	if box == nil {
		return nil
	}
	var changes store.MailboxChanges
	if changed || force {
		var err error
		changes, err = c.Store.MailboxChanges(ctx, c.user.Account, box.id, box.state)
		if errors.Is(err, store.ErrNotFound) {
			return errMailboxGone
		}
		if err != nil {
			c.mu.Lock()
			c.changed = true
			c.mu.Unlock()
			return err
		}
		box.state = changes.ModSeq
	}
	gone := box.view.uids.Intersect(changes.Expunged)
	if len(box.pending) > 0 {
		gone = uidset.Of(append(gone, box.pending...)...)
	}
	box.pending = nil
	if !expunges {
		box.pending, gone = gone, nil
	}
	if err := c.tellExpunged(gone); err != nil {
		return err
	}
	last := box.view.uids.Last()
	var added uidset.Set
	for _, m := range changes.Changed {
		if m.UID > last {
			box.view.add(m.UID)
			added.Add(m.UID)
		}
	}
	if len(added) > 0 {
		c.out = fmt.Appendf(c.out, "* %d EXISTS\r\n", box.view.count())
	}
	c.tellKeywords(keywordsOf(changes.Changed))
	for i := range changes.Changed {
		// The flags of a new message are for the client to ask.
		if m := &changes.Changed[i]; m.UID <= last && (c.notifying == nil || c.notifying.selected.flags) {
			if seq := box.view.seq(m.UID); seq > 0 {
				if err := c.tellFlags(seq, m); err != nil {
					return err
				}
			}
		}
	}
	if len(added) > 0 {
		err := c.fetchNew(ctx, added)
		box.own = nil
		return err
	}
	return nil
}

// tellExpunged takes messages out of the mailbox as the client knows it.
func (c *conn) tellExpunged(gone uidset.Set) error {
	if len(gone) == 0 {
		return nil
	}
	if c.qresync {
		c.out = append(c.out, "* VANISHED "...)
		c.out = append(gone.Append(c.out), "\r\n"...)
	} else {
		// From the last to the first, so the numbers of the others stay the same.
		for _, r := range slices.Backward(c.box.view.seqs(gone)) {
			for seq := r.Last; seq >= r.First; seq-- {
				c.out = fmt.Appendf(c.out, "* %d EXPUNGE\r\n", seq)
				if err := c.flushIfFull(); err != nil {
					return err
				}
			}
		}
	}
	c.box.view.remove(gone)
	return nil
}

// change makes a change whose outcome the client hears in the answer itself. When it was the
// only change in the account the client knows all of it then. Otherwise update tells this one
// again, with those of others.
func (c *conn) change(ctx context.Context, do func(ctx context.Context) error) error {
	var own store.Own
	err := c.changeAndTell(own.Context(ctx), do)
	c.box.state = own.After(store.State{ModSeq: c.box.state}).ModSeq
	return err
}

// changeAndTell makes a change that update tells the client of, as if it were of another.
func (c *conn) changeAndTell(ctx context.Context, do func(ctx context.Context) error) error {
	err := do(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errMailboxGone
	}
	return err
}

// selection gives the UIDs of the messages that a command is about, in as few ranges as
// possible: they can have UIDs in them that are not in the mailbox, but none that the client
// does not know yet.
func (c *conn) selection(n numbers, byUID bool) (uidset.Set, error) {
	v := &c.box.view
	count, last := v.count(), v.uids.Last()
	switch {
	case n.saved:
		return v.uids.Intersect(c.found), nil
	case byUID && count == 0:
		return nil, nil
	case byUID:
		return n.set(last).Intersect(uidset.Set{{First: 1, Last: last}}), nil
	}
	seqs := n.set(count)
	if count == 0 || seqs.Last() > count {
		return nil, bad("There are fewer messages than that")
	}
	return v.cover(seqs), nil
}

// close forgets the mailbox that is open.
func (c *conn) close() { c.box, c.found = nil, nil }

func (c *conn) unselect(_ context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	c.close()
	return "", nil
}

func (c *conn) closeMailbox(ctx context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	if !c.box.readOnly {
		if _, _, err := c.Store.Expunge(ctx, c.user.Account, c.box.id, store.AllUIDs); err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	c.close()
	return "", nil
}

func (c *conn) selectMailbox(ctx context.Context, p *parser, _ string) (string, error) {
	return c.open(ctx, p, false)
}

func (c *conn) examine(ctx context.Context, p *parser, _ string) (string, error) {
	return c.open(ctx, p, true)
}

// resync is what a client that was here before knows of a mailbox (RFC 7162, 3.2.5).
type resync struct {
	uidValidity uint32
	modseq      uint64
	uids        uidset.Set
}

func (p *parser) resync() *resync {
	if !p.c.qresync {
		p.fail("Turn QRESYNC on with ENABLE first")
	}
	r := &resync{uids: store.AllUIDs}
	p.space()
	p.need('(')
	r.uidValidity = p.number()
	p.space()
	r.modseq = p.number64()
	more := p.take(' ')
	if more && !p.peek('(') {
		r.uids = p.knownUIDs()
		more = p.take(' ')
	}
	if more {
		// Pairs of sequence numbers and UIDs, for a server that does not remember what was
		// expunged. This one does.
		p.need('(')
		p.knownUIDs()
		p.space()
		p.knownUIDs()
		p.need(')')
	}
	p.need(')')
	return r
}

func (c *conn) open(ctx context.Context, p *parser, readOnly bool) (string, error) {
	p.space()
	path := p.mailbox()
	var known *resync
	condstore := c.condstore
	if p.take(' ') {
		p.list(func() {
			switch name := p.keyword(); name {
			case "CONDSTORE":
				condstore = true
			case "QRESYNC":
				known = p.resync()
			default:
				p.fail("SELECT does not know " + printable(name))
			}
		})
	}
	if err := p.end(); err != nil {
		return "", err
	}
	c.condstore = condstore
	if c.box != nil {
		// Also when the other one cannot be opened.
		c.close()
		c.out = append(c.out, "* OK [CLOSED] The other mailbox is closed\r\n"...)
	}
	n, err := c.find(ctx, path)
	if err != nil {
		return "", err
	}
	m, err := c.Store.OpenMailbox(ctx, c.user.Account, n.ID)
	if err != nil {
		return "", failure(err)
	}
	box := &selected{id: m.ID, uidValidity: m.UIDValidity, readOnly: readOnly, view: newView(m.UIDs), state: m.ReadAt}
	permanent, access := knownFlags+` \*`, "READ-WRITE"
	if readOnly {
		permanent, access = "", "READ-ONLY"
	}
	c.out = fmt.Appendf(c.out, "* FLAGS (%s)\r\n* OK [PERMANENTFLAGS (%s)] Flags that stay\r\n* %d EXISTS\r\n", knownFlags, permanent, box.view.count())
	if !c.rev2 {
		c.out = append(c.out, "* 0 RECENT\r\n"...)
	}
	c.out = fmt.Appendf(c.out, "* OK [UIDVALIDITY %d] UIDs are valid\r\n* OK [UIDNEXT %d] The next UID\r\n* OK [HIGHESTMODSEQ %d] The last change\r\n* OK [MAILBOXID (%s)] The same as in JMAP\r\n",
		m.UIDValidity, m.UIDNext, m.HighestModSeq, mailboxID(m.ID))
	if c.rev2 {
		c.out = append(c.out, "* LIST () \"/\" "...)
		c.out = append(c.quoteName(c.out, n.path), "\r\n"...)
	}
	c.box = box
	if known != nil && known.uidValidity == m.UIDValidity && known.modseq < m.HighestModSeq {
		if err := c.catchUp(ctx, known); err != nil {
			return "", err
		}
	}
	return "[" + access + "] The mailbox is open", nil
}

// catchUp tells what changed since the client was here the last time.
func (c *conn) catchUp(ctx context.Context, known *resync) error {
	changes, err := c.Store.MailboxChanges(ctx, c.user.Account, c.box.id, known.modseq)
	if errors.Is(err, store.ErrNotFound) {
		return errMailboxGone
	}
	if err != nil {
		return err
	}
	if err := c.tellVanished(changes.Expunged, known.uids); err != nil {
		return err
	}
	c.tellKeywords(keywordsOf(changes.Changed))
	for i := range changes.Changed {
		m := &changes.Changed[i]
		// One that came in meanwhile is for update.
		if seq := c.box.view.seq(m.UID); seq > 0 && known.uids.Has(m.UID) {
			if err := c.tellFlags(seq, m); err != nil {
				return err
			}
		}
	}
	return nil
}

// tellVanished tells which of these UIDs are gone, of messages that this client knew in an
// earlier connection. One that is still in the view is for update.
func (c *conn) tellVanished(expunged, known uidset.Set) error {
	if gone := expunged.Intersect(known).Without(c.box.view.uids); len(gone) > 0 {
		c.out = append(c.out, "* VANISHED (EARLIER) "...)
		c.out = append(gone.Append(c.out), "\r\n"...)
	}
	return c.flushIfFull()
}
