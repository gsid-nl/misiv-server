// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// Searching as IMAP does is in one mailbox, also among the messages with \Deleted, and it can
// look at things the database does not have: every field of the header, and the whole text.
// So a search is done twice. The database gives the messages that can fit, and unless it can
// tell for certain those are looked at here.

// Test is what a Term says of a message.
type Test int

const (
	// And is true when all of Terms are, so also without any, Or when one is, and Not when the
	// only one is not.
	And Test = iota
	Or
	Not
	// InUIDs is for UIDs, and HasFlag, HasKeyword and HasDeleted for the flags.
	InUIDs
	HasFlag
	HasKeyword
	HasDeleted
	// ReceivedSince and ReceivedBefore are for Time.
	ReceivedSince
	ReceivedBefore
	// SentSince and SentBefore are for the day in Time, and look at the day in the Date field
	// as the sender wrote it, whatever the time zone.
	SentSince
	SentBefore
	// These are for Number. ChangedSince includes that MODSEQ.
	LargerThan
	SmallerThan
	ChangedSince
	HasID
	HasThread
	// The others are for Text, as a part of what they look in. InHeader is for the field with
	// the name Field, which only has to be there when Text is empty. InText is the header and
	// the body.
	InSubject
	InFrom
	InTo
	InCc
	InBcc
	InHeader
	InBody
	InText
)

// Term is a condition for a message.
type Term struct {
	Test        Test
	Terms       []Term
	UIDs        uidset.Set
	Flag        Flags
	Time        time.Time
	Number      uint64
	Field, Text string

	// needs is how much of a message has to be read for it.
	needs depth
}

// depth is how much of a message has to be read for a Term.
type depth int

const (
	needsRow depth = iota
	needsContent
	needsFile
)

// prepared gives the term as it is looked at: the text without capitals and accents, and what
// is the least work first.
func (t Term) prepared() Term {
	switch t.Test {
	case InSubject, InFrom, InTo, InCc, InBcc:
		t.needs = needsContent
		t.Text = searchText(t.Text, 1000)
	case InHeader, InBody, InText:
		t.needs = needsFile
		if t.Test == InHeader && isContentField(t.Field) {
			t.needs = needsContent
		}
		t.Text = foldText(t.Text)
	}
	terms := make([]Term, len(t.Terms))
	for i, term := range t.Terms {
		terms[i] = term.prepared()
		t.needs = max(t.needs, terms[i].needs)
	}
	slices.SortStableFunc(terms, func(a, b Term) int { return cmp.Compare(a.needs, b.needs) })
	t.Terms = terms
	return t
}

// foldText makes a text fit to look in: white space is one space, because a text can have
// its lines broken anywhere.
func foldText(s string) string {
	s = Fold(strings.ToValidUTF8(s, "�"))
	var b strings.Builder
	b.Grow(len(s))
	space := false
	from := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ' ' && (c < '\t' || c > '\r') {
			space = false
			continue
		} else if c == ' ' && !space {
			space = true
			continue
		}
		b.WriteString(s[from:i])
		if from = i + 1; !space {
			b.WriteByte(' ')
			space = true
		}
	}
	if from == 0 {
		return s
	}
	b.WriteString(s[from:])
	return b.String()
}

// where writes the term as SQL for messages without \Deleted. With exact false it is also
// true for messages that do not fit, but never false for one that does.
func (t Term) where(q *query) (condition string, exact bool) {
	add := func(condition string, args ...any) (string, bool) {
		q.arg(args...)
		return condition, true
	}
	contains := func(column string) (string, bool) {
		q.messages = true
		return add("COALESCE(m."+column+", '') LIKE ?", "%"+escapeLike(t.Text)+"%")
	}
	switch t.Test {
	case And, Or:
		word, parts := " AND ", []string{"TRUE"}
		if t.Test == Or {
			word, parts = " OR ", []string{"FALSE"}
		}
		exact := true
		for _, term := range t.Terms {
			part, certain := term.where(q)
			parts, exact = append(parts, part), exact && certain
		}
		return "(" + strings.Join(parts, word) + ")", exact
	case Not:
		args := len(q.args)
		condition, exact := t.Terms[0].where(q)
		if !exact {
			q.args = q.args[:args]
			return "TRUE", false
		}
		return "NOT " + condition, true
	case InUIDs:
		switch {
		case len(t.UIDs) == 0:
			return "FALSE", true
		case len(t.UIDs) > maxRanges:
			condition, _ := add("(t.uid BETWEEN ? AND ?)", t.UIDs[0].First, t.UIDs.Last())
			return condition, false
		}
		condition, args := uidCondition(t.UIDs)
		return add(condition, args...)
	case HasFlag:
		return add("(t.flags & ? <> 0)", t.Flag)
	case HasKeyword:
		condition, arg := hasKeyword("t", t.Text)
		return add(condition, arg)
	case HasDeleted:
		return "FALSE", true
	case ReceivedSince:
		return add("(t.received_at >= ?)", t.Time.UTC())
	case ReceivedBefore:
		return add("(t.received_at < ?)", t.Time.UTC())
	case SentSince:
		q.messages = true
		condition, _ := add("(m.sent_at >= ?)", t.Time.Add(-24*time.Hour))
		return condition, false
	case SentBefore:
		q.messages = true
		condition, _ := add("(m.sent_at < ?)", t.Time.Add(24*time.Hour))
		return condition, false
	case LargerThan:
		q.messages = true
		return add("(m.size > ?)", t.Number)
	case SmallerThan:
		q.messages = true
		return add("(m.size < ?)", t.Number)
	case ChangedSince:
		return add("(t.modseq >= ?)", t.Number)
	case HasID:
		return add("(t.message_id = ?)", t.Number)
	case HasThread:
		return add("(t.thread_id = ?)", t.Number)
	case InSubject:
		return contains("subject_text")
	case InFrom:
		return contains("from_text")
	case InTo:
		return contains("to_text")
	case InCc:
		return contains("cc_text")
	case InBcc:
		return contains("bcc_text")
	}
	return "TRUE", false
}

// SearchMailbox gives the messages of a mailbox that fit, and the highest MODSEQ of them.
func (s *Store) SearchMailbox(ctx context.Context, account, mailbox uint64, t Term) (found uidset.Set, modseq uint64, err error) {
	t = t.prepared()
	q := &query{account: account, args: []any{mailbox, account}}
	condition, exact := t.where(q)
	if exact {
		from := "mailbox_messages t"
		if q.messages {
			from += " JOIN messages m ON m.id = t.message_id"
		}
		rows, err := s.db.QueryContext(ctx, "SELECT t.uid, t.modseq FROM "+from+" WHERE t.mailbox_id = "+ownMailbox+" AND "+condition+" ORDER BY t.uid", q.args...)
		if err != nil {
			return nil, 0, err
		}
		var uid uint32
		var changed uint64
		into := []any{&uid, &changed}
		if err := scanAll(rows, func() error {
			err := rows.Scan(into...)
			found.Add(uid)
			modseq = max(modseq, changed)
			return err
		}); err != nil {
			return nil, 0, err
		}
	} else if found, modseq, err = s.lookThrough(ctx, t, false, condition, q.args); err != nil {
		return nil, 0, err
	}
	deleted, last, err := s.lookThrough(ctx, t, true, "TRUE", []any{mailbox, account})
	if err != nil {
		return nil, 0, err
	}
	if len(deleted) > 0 {
		found = uidset.Of(append(found, deleted...)...)
	}
	return found, max(modseq, last), nil
}

// searchAtOnce is how many messages are read from the database together to look at.
const searchAtOnce = 1000

// lookThrough looks at the messages for which a condition is true, with \Deleted or without.
func (s *Store) lookThrough(ctx context.Context, t Term, deleted bool, condition string, args []any) (found uidset.Set, modseq uint64, err error) {
	columns, from := "m.size, m.blob_hash, m.sent_at", "mailbox_messages t JOIN messages m ON m.id = t.message_id"
	hash, withContent := "m.blob_hash", t.needs >= needsContent
	if deleted {
		columns, from, hash = "t.size, t.blob_hash, NULL", "deleted_messages t", "t.blob_hash"
		withContent = withContent || t.looksAtSent()
	}
	if withContent {
		columns += ", b.content_version, b.content"
		from += " JOIN blobs b ON b.hash = " + hash
	} else {
		columns += ", 0, NULL"
	}
	statement := "SELECT t.uid, t.flags, t.keywords, t.modseq, t.message_id, t.thread_id, t.received_at, " + columns + " FROM " + from +
		" WHERE t.mailbox_id = " + ownMailbox + " AND " + condition + " AND t.uid > ? ORDER BY t.uid LIMIT ?"
	for after := uint32(0); ; {
		rows, err := s.db.QueryContext(ctx, statement, append(slices.Clone(args), after, searchAtOnce)...)
		if err != nil {
			return nil, 0, err
		}
		var list []*candidate
		if err := scanAll(rows, func() error {
			c := &candidate{s: s, ctx: ctx}
			c.Deleted = deleted
			var keywords string
			var hash sql.RawBytes
			err := rows.Scan(&c.UID, &c.Flags, &keywords, &c.ModSeq, &c.ID, &c.Thread, &c.ReceivedAt, &c.Blob.Size, &hash, &c.sentAt, &c.version, &c.content)
			copy(c.Blob.ID[:], hash)
			c.Keywords, c.read = strings.Fields(keywords), withContent
			list = append(list, c)
			return err
		}); err != nil {
			return nil, 0, err
		}
		fits, err := lookAt(list, t)
		if err != nil {
			return nil, 0, err
		}
		for i, c := range list {
			if fits[i] {
				found.Add(c.UID)
				modseq = max(modseq, c.ModSeq)
			}
		}
		if len(list) < searchAtOnce {
			return found, modseq, nil
		}
		after = list[len(list)-1].UID
	}
}

// lookAt tells of each message whether it fits. Reading the messages themselves goes
// together, because that is the most work.
func lookAt(list []*candidate, t Term) ([]bool, error) {
	fits := make([]bool, len(list))
	count := 1
	if t.needs >= needsContent {
		count = min(8, runtime.GOMAXPROCS(0), len(list)/8+1)
	}
	var next atomic.Int64
	var failed atomic.Pointer[error]
	var workers group.Group
	for range count {
		workers.Go(func() {
			for failed.Load() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(list) {
					return
				}
				c := list[i]
				fit, err := c.fits(&t)
				c.close()
				if errors.Is(err, blob.ErrNotFound) {
					// The file is gone, and then nothing can be found in it.
					fit, err = false, nil
				}
				if err != nil {
					failed.Store(&err)
					return
				}
				fits[i] = fit
				list[i].forget()
			}
		})
	}
	workers.Wait()
	if err := failed.Load(); err != nil {
		return nil, *err
	}
	return fits, nil
}

func (t *Term) looksAtSent() bool {
	return t.Test == SentSince || t.Test == SentBefore || slices.ContainsFunc(t.Terms, func(t Term) bool { return t.looksAtSent() })
}

// candidate is a message that can fit. What is read of it is kept for the next term.
type candidate struct {
	MailboxMessage
	s   *Store
	ctx context.Context
	// sentAt is NULL when the message has no date, or it has \Deleted.
	sentAt sql.NullTime
	// read tells whether content was read from the database.
	read   bool
	parts  *message.Content
	file   blob.File
	header message.Header
	// text is the whole text of the body, ready to look in.
	text    string
	hasText bool
}

func (c *candidate) close() {
	if c.file != nil {
		c.file.Close()
	}
}

// forget lets go of what takes much memory.
func (c *candidate) forget() { c.content, c.parts, c.file, c.header, c.text = nil, nil, nil, nil, "" }

func (c *candidate) fits(t *Term) (bool, error) {
	switch t.Test {
	case And, Or:
		for i := range t.Terms {
			if fit, err := c.fits(&t.Terms[i]); err != nil || fit == (t.Test == Or) {
				return fit, err
			}
		}
		return t.Test == And, nil
	case Not:
		fit, err := c.fits(&t.Terms[0])
		return !fit, err
	case InUIDs:
		return t.UIDs.Has(c.UID), nil
	case HasFlag:
		return c.Flags&t.Flag != 0, nil
	case HasKeyword:
		if flag, ok := flagNames[strings.ToLower(t.Text)]; ok {
			return c.Flags&flag != 0, nil
		}
		return slices.Contains(c.Keywords, strings.ToLower(t.Text)), nil
	case HasDeleted:
		return c.Deleted, nil
	case ReceivedSince:
		return !c.ReceivedAt.Before(t.Time), nil
	case ReceivedBefore:
		return c.ReceivedAt.Before(t.Time), nil
	case SentSince, SentBefore:
		return c.sent(t)
	case LargerThan:
		return uint64(c.Blob.Size) > t.Number, nil
	case SmallerThan:
		return uint64(c.Blob.Size) < t.Number, nil
	case ChangedSince:
		return c.ModSeq >= t.Number, nil
	case HasID:
		return c.ID == t.Number, nil
	case HasThread:
		return c.Thread == t.Number, nil
	}
	if err := c.readParts(); err != nil {
		return false, err
	}
	in := func(field string, limit int) (bool, error) {
		return strings.Contains(searchText(addressText(c.parts, field), limit), t.Text), nil
	}
	switch t.Test {
	case InSubject:
		subject := ""
		if c.parts.Subject != nil {
			subject = *c.parts.Subject
		}
		return strings.Contains(searchText(subject, 1000), t.Text), nil
	case InFrom:
		return in("from", 1000)
	case InTo:
		return in("to", 10000)
	case InCc:
		return in("cc", 10000)
	case InBcc:
		return in("bcc", 10000)
	case InHeader:
		return c.inHeader(t)
	}
	if t.Test == InText {
		if err := c.readHeader(); err != nil {
			return false, err
		}
		for _, f := range c.header {
			if strings.Contains(foldText(f.Name+": "+message.DecodeWords(f.Value())), t.Text) {
				return true, nil
			}
		}
	}
	if !c.hasText {
		var b strings.Builder
		if err := c.readText(&b, c.parts.Body); err != nil {
			return false, err
		}
		c.text, c.hasText = b.String(), true
	}
	return strings.Contains(c.text, t.Text), nil
}

// sent looks at the day in the Date field.
func (c *candidate) sent(t *Term) (bool, error) {
	since := t.Test == SentSince
	if !c.Deleted {
		if !c.sentAt.Valid {
			return false, nil
		}
		// Only within a day of it the time zone makes a difference.
		if away := c.sentAt.Time.Sub(t.Time); away > 24*time.Hour || away < -24*time.Hour {
			return since == (away > 0), nil
		}
	}
	if err := c.readParts(); err != nil {
		return false, err
	}
	at, err := time.Parse(time.RFC3339, c.parts.SentAt)
	if err != nil {
		return false, nil
	}
	day := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
	return since == !day.Before(t.Time), nil
}

// readParts reads what the message says about itself.
func (c *candidate) readParts() (err error) {
	if c.parts != nil {
		return nil
	}
	if !c.read {
		if err := c.s.db.QueryRowContext(c.ctx, "SELECT content_version, content FROM blobs WHERE hash = ?", c.Blob.ID[:]).Scan(&c.version, &c.content); err != nil {
			return err
		}
	}
	c.parts, _, err = c.s.readContent(c.ctx, c.Blob.ID, c.version, c.content)
	return err
}

func (c *candidate) open() (err error) {
	if c.file == nil {
		c.file, err = c.s.OpenKnownBlob(c.ctx, c.Blob.ID)
	}
	return err
}

func (c *candidate) readHeader() error {
	if c.header != nil {
		return nil
	}
	if err := c.open(); err != nil {
		return err
	}
	raw := make([]byte, c.parts.Body.Start)
	if _, err := c.file.ReadAt(raw, 0); err != nil && err != io.EOF {
		return err
	}
	var err error
	c.header, err = message.ParseHeader(bytes.NewReader(raw))
	return err
}

// isContentField tells whether what the message says about itself has a field.
func isContentField(name string) bool {
	_, known := contentField(&message.Content{}, name)
	return known
}

// contentField gives the text of a field, nil when the message does not have it.
func contentField(c *message.Content, name string) (text *string, known bool) {
	ids := func(list []string) (*string, bool) {
		if list == nil {
			return nil, true
		}
		text := ""
		if len(list) > 0 {
			text = "<" + strings.Join(list, "> <") + ">"
		}
		return &text, true
	}
	switch name = strings.ToLower(name); name {
	case "subject":
		return c.Subject, true
	case "from", "sender", "reply-to", "to", "cc", "bcc":
		if addressesIn(c, name) == nil {
			return nil, true
		}
		text := addressText(c, name)
		return &text, true
	case "message-id":
		return ids(c.MessageID)
	case "in-reply-to":
		return ids(c.InReplyTo)
	case "references":
		return ids(c.References)
	}
	return nil, false
}

func (c *candidate) inHeader(t *Term) (bool, error) {
	if text, known := contentField(c.parts, t.Field); known {
		return text != nil && strings.Contains(foldText(*text), t.Text), nil
	}
	if err := c.readHeader(); err != nil {
		return false, err
	}
	for _, f := range c.header.All(t.Field) {
		if strings.Contains(foldText(message.DecodeWords(f.Value())), t.Text) {
			return true, nil
		}
	}
	return false, nil
}

// maxSearchedText is how much of one part is looked in. Nobody writes a text as long; this is
// for a file that says it is one.
const maxSearchedText = 4 << 20

// readText adds the texts of a part and the parts in it, and the names of files.
func (c *candidate) readText(b *strings.Builder, p *message.Part) error {
	for _, part := range p.Parts {
		if err := c.readText(b, part); err != nil {
			return err
		}
	}
	if p.Message != nil {
		return c.readText(b, p.Message.Body)
	}
	if name := p.Name(); name != "" {
		b.WriteString(foldText(name) + "\n")
	}
	if !strings.HasPrefix(p.Type, "text/") {
		return nil
	}
	if err := c.open(); err != nil {
		return err
	}
	raw, err := io.ReadAll(message.Decode(io.NewSectionReader(c.file, p.Start, min(p.End-p.Start, maxSearchedText)), p.Encoding))
	if err != nil {
		return err
	}
	text, _ := message.DecodeText(raw, p.Charset())
	if p.Type == "text/html" {
		text = message.HTMLText(strings.NewReader(text))
	}
	// The line break keeps the end of one part and the start of the next apart.
	b.WriteString(foldText(text) + "\n")
	return nil
}
