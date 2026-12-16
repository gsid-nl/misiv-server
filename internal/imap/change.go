// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// storeAtOnce is of how many messages the flags change in one step. Others can change the
// account between two steps.
const storeAtOnce = 5000

// errReadOnly is for a change in a mailbox that was opened with EXAMINE.
var errReadOnly = no("", "The mailbox is open to read only")

// expungeIssued is for an answer that misses messages, because somebody else removed them.
const expungeIssued = "[EXPUNGEISSUED] Some of the messages are gone"

func (c *conn) store(ctx context.Context, p *parser, _ string) (string, error) {
	return c.storeFlags(ctx, p, false)
}

func (c *conn) storeUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.storeFlags(ctx, p, true)
}

func (c *conn) storeFlags(ctx context.Context, p *parser, byUID bool) (string, error) {
	p.space()
	which := p.numbers()
	p.space()
	var change store.MailboxFlags
	if p.peek('(') {
		p.list(func() {
			if !p.is("UNCHANGEDSINCE") {
				p.fail("STORE knows only UNCHANGEDSINCE")
			}
			p.space()
			since := p.number64()
			change.UnchangedSince = &since
		})
		p.space()
	}
	add, remove := p.take('+'), p.take('-')
	what, silent := strings.CutSuffix(p.keyword(), ".SILENT")
	if what != "FLAGS" || add && remove {
		p.fail("STORE changes FLAGS")
	}
	p.space()
	flags := p.flags(true)
	if err := p.end(); err != nil {
		return "", err
	}
	if c.box.readOnly {
		return "", errReadOnly
	}
	if change.UnchangedSince != nil {
		if err := c.tellModSeqs(ctx); err != nil {
			return "", err
		}
	}
	if remove {
		change.Remove, change.RemoveKeywords, change.RemoveDeleted = flags.flags, flags.keywords, flags.deleted
	} else {
		change.Add, change.AddKeywords, change.AddDeleted, change.Replace = flags.flags, flags.keywords, flags.deleted, !add
	}
	uids, err := c.selection(which, byUID)
	if err != nil {
		return "", err
	}
	// The client hears first what others did, so this is the only change after it. But one
	// that counts on its own change from the moment it sent it, hears the flags from before that
	// now, and then it has to hear the new ones as well.
	state := c.box.state
	if err := c.update(ctx, false, false); err != nil {
		return "", err
	}
	run := c.change
	if c.box.state != state {
		run = c.changeAndTell
	}
	var modified uidset.Set
	gone := false
	for part := range c.box.view.seqs(uids).Chunks(storeAtOnce, maxRanges) {
		var result store.FlagResult
		if err := run(ctx, func(ctx context.Context) (err error) {
			result, err = c.Store.ChangeMailboxFlags(ctx, c.user.Account, c.box.id, c.box.view.cover(part), change)
			return err
		}); err != nil {
			return "", failure(err)
		}
		if len(result.Messages)+result.Modified.Len() < part.Len() {
			gone = true
		}
		if byUID {
			modified = append(modified, result.Modified...)
		} else {
			modified = append(modified, c.box.view.seqs(result.Modified)...)
		}
		if silent && !c.condstore {
			continue
		}
		if !silent {
			c.tellKeywords(keywordsOf(result.Messages))
		}
		for i := range result.Messages {
			m := &result.Messages[i]
			c.out = fmt.Appendf(c.out, "* %d FETCH (", c.box.view.seq(m.UID))
			if byUID || c.qresync {
				c.out = fmt.Appendf(c.out, "UID %d ", m.UID)
			}
			if !silent {
				c.out = append(appendFlags(c.out, m), ' ')
			}
			if c.condstore {
				c.out = fmt.Appendf(c.out, "MODSEQ (%d) ", m.ModSeq)
			}
			c.out = append(c.out[:len(c.out)-1], ")\r\n"...)
			if err := c.flushIfFull(); err != nil {
				return "", err
			}
		}
	}
	switch {
	case len(modified) > 0:
		return fmt.Sprintf("[MODIFIED %s] Not all of them", uidset.Of(modified...)), nil
	case gone:
		return expungeIssued, nil
	}
	return "", nil
}

func (c *conn) copy(ctx context.Context, p *parser, _ string) (string, error) {
	return c.copyTo(ctx, p, false, false)
}

func (c *conn) copyUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.copyTo(ctx, p, true, false)
}

func (c *conn) move(ctx context.Context, p *parser, _ string) (string, error) {
	return c.copyTo(ctx, p, false, true)
}

func (c *conn) moveUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.copyTo(ctx, p, true, true)
}

// errTryCreate says that the client can make the mailbox it wants to put a message in.
var errTryCreate = no("TRYCREATE", "There is no such mailbox")

func (c *conn) copyTo(ctx context.Context, p *parser, byUID, move bool) (string, error) {
	p.space()
	which := p.numbers()
	p.space()
	path := p.mailbox()
	if err := p.end(); err != nil {
		return "", err
	}
	if move && c.box.readOnly {
		return "", errReadOnly
	}
	uids, err := c.selection(which, byUID)
	if err != nil {
		return "", err
	}
	t, err := c.tree(ctx)
	if err != nil {
		return "", err
	}
	to := t.find(path)
	if to == nil {
		return "", errTryCreate
	}
	copied, err := c.Store.CopyMessages(ctx, c.user.Account, c.box.id, uids, to.ID, move)
	if errors.Is(err, store.ErrNotFound) {
		return "", errTryCreate
	}
	if err != nil {
		return "", failure(err)
	}
	if len(copied.From) == 0 {
		return "There was nothing there", nil
	}
	var from, there uidset.Set
	for i := range copied.From {
		from.Add(copied.From[i])
		there.Add(copied.To[i])
	}
	code := fmt.Sprintf("[COPYUID %d %s %s]", copied.UIDValidity, from, there)
	if !move {
		return code + " Copied", nil
	}
	c.out = fmt.Appendf(c.out, "* OK %s Moved\r\n", code)
	return c.expunged(ctx)
}

func (c *conn) expunge(ctx context.Context, p *parser, _ string) (string, error) {
	return c.expungeThese(ctx, p, false)
}

func (c *conn) expungeUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.expungeThese(ctx, p, true)
}

func (c *conn) expungeThese(ctx context.Context, p *parser, byUID bool) (string, error) {
	var which numbers
	if byUID {
		p.space()
		which = p.numbers()
	}
	if err := p.end(); err != nil {
		return "", err
	}
	if c.box.readOnly {
		return "", errReadOnly
	}
	uids := store.AllUIDs
	if byUID {
		var err error
		if uids, err = c.selection(which, true); err != nil {
			return "", err
		}
	}
	if _, _, err := c.Store.Expunge(ctx, c.user.Account, c.box.id, uids); err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	return c.expunged(ctx)
}

// expunged tells what is gone, after a command that removed messages.
func (c *conn) expunged(ctx context.Context) (string, error) {
	if err := c.update(ctx, true, true); err != nil {
		return "", err
	}
	if c.qresync {
		return fmt.Sprintf("[HIGHESTMODSEQ %d] Done", c.box.state), nil
	}
	return "", nil
}

// append puts a message in a mailbox.
func (c *conn) append(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	path := p.mailbox()
	p.space()
	var flags messageFlags
	m := store.NewMessage{ReceivedAt: time.Now()}
	if p.peek('(') {
		flags = p.flags(false)
		p.space()
	}
	if p.peek('"') {
		m.ReceivedAt = p.dateTime()
		p.space()
	}
	wrapped := p.is("UTF8")
	if wrapped {
		p.space()
		p.need('(')
	}
	binary := p.peek('~')
	size, waits := p.announce()
	if p.err != nil {
		return "", p.err
	}
	t, err := c.tree(ctx)
	if err != nil {
		return "", err
	}
	// All that can be wrong is told before the client sends the message, when it waits.
	n := t.find(path)
	switch {
	case n == nil:
		return "", errTryCreate
	case size == 0:
		return "", no("", "The message is empty")
	case size > c.MaxMessageBytes:
		return "", errTooBig
	}
	if used, quota, _, err := c.Store.Usage(ctx, c.user.Account); err != nil {
		return "", err
	} else if quota > 0 && used+size > quota {
		return "", failure(store.ErrOverQuota)
	}
	if err := store.CheckKeywords(flags.keywords); err != nil {
		return "", failure(err)
	}

	p.accept(waits)
	spool := c.Spooler.New(c.MaxMessageBytes)
	defer spool.Close()
	failed, err := c.receive(spool, size, binary)
	if err != nil {
		return "", err
	}
	if p.rest, err = c.readLine(); err != nil {
		return "", err
	}
	if wrapped {
		p.need(')')
	}
	if p.err == nil && p.peek(' ') {
		p.err = bad("APPEND takes one message")
	}
	if err := p.end(); err != nil {
		return "", err
	}
	if errors.Is(failed, blob.ErrTooLarge) {
		return "", errTooBig
	}
	if failed != nil {
		return "", failed
	}
	m.Content, m.Mailboxes, m.Flags, m.Keywords = spool, []uint64{n.ID}, flags.flags, flags.keywords
	added, err := c.Store.AddMessage(ctx, c.user.Account, m)
	if errors.Is(err, store.ErrNotFound) {
		return "", errTryCreate
	}
	if err != nil {
		return "", failure(err)
	}
	if flags.deleted {
		if _, err := c.Store.ChangeMailboxFlags(ctx, c.user.Account, n.ID, uidset.Set{{First: added.UID, Last: added.UID}}, store.MailboxFlags{AddDeleted: true}); err != nil {
			return "", failure(err)
		}
	}
	return fmt.Sprintf("[APPENDUID %d %d] Added", n.UIDValidity, added.UID), nil
}

var errBinary = no("UNKNOWN-CTE", "A line does not end with CR LF: encode what is not text as base64")

var errTooBig = no("TOOBIG", "The message is too large")

// receive reads a message of a given size, with its line ends made right. failed is why it
// could not be kept; all of it is read then too. err is the end of the connection.
//
// With binary it can have parts that are not text (RFC 3516), and making those right would
// spoil them. Then it is not taken, because no other server can get such a message from here.
func (c *conn) receive(spool *blob.Spool, size int64, binary bool) (failed, err error) {
	n := message.NewNormalizer(spool)
	for left := size; left > 0; {
		if len(c.in.Unread()) == 0 {
			if err := c.more(); err != nil {
				return nil, err
			}
		}
		// Straight from the buffer of the connection.
		piece := c.in.Unread()
		piece = piece[:min(int64(len(piece)), left)]
		if failed == nil {
			_, failed = n.Write(piece)
		}
		c.in.Skip(len(piece))
		left -= int64(len(piece))
	}
	if failed == nil {
		failed = n.Flush()
	}
	if failed == nil && binary && n.Changed {
		failed = errBinary
	}
	return failed, nil
}
