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
	"math"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/uidset"
	"github.com/gsid-nl/misiv-server/internal/words"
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
	// the body, and InMessage is the subject, who it is from and to, and the body.
	InSubject
	InFrom
	InTo
	InCc
	InBcc
	InHeader
	InBody
	InText
	InMessage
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
	// found is what the index of words knows of it, nil when that was not asked.
	found *foundWords
}

// depth is how much of a message has to be read for a Term.
type depth int

const (
	needsRow depth = iota
	// needsFew is for what the index of words knows of all but the newest messages.
	needsFew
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
	case InHeader, InBody, InText, InMessage:
		t.needs = needsFile
		if t.Test == InHeader && isContentField(t.Field) {
			t.needs = needsContent
		}
		t.Text = foldText(t.Text)
	}
	if t.found != nil && t.found.exact {
		t.needs = needsFew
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
// its lines broken anywhere, and what is too long for a word is cut off.
func foldText(s string) string { return words.Clip(foldSpaces(Fold(strings.ToValidUTF8(s, "�")))) }

func foldSpaces(s string) string {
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
// true for messages that do not fit, but never false for one that does. All that is only so for
// the messages up to known.
func (t Term) where(q *query) (condition string, exact bool) {
	add := func(condition string, args ...any) (string, bool) {
		q.arg(args...)
		return condition, true
	}
	contains := func(column string) (string, bool) {
		q.messages = true
		return add("("+t.found.where("t.message_id")+" AND COALESCE(m."+column+", '') LIKE ?)", "%"+escapeLike(t.Text)+"%")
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
	case InSubject, InFrom, InTo, InCc, InBcc:
		return contains(textColumn[t.Test])
	}
	return t.found.where("t.message_id"), t.found != nil && t.found.exact
}

// known is the last message for which the index of words is enough to say whether a text is in it.
func (t *Term) known() uint64 {
	last := uint64(math.MaxUint64)
	if t.Test >= InHeader && t.found != nil {
		last = t.found.last
	}
	for i := range t.Terms {
		last = min(last, t.Terms[i].known())
	}
	return last
}

// SearchMailbox gives the messages of a mailbox that fit, and the highest MODSEQ of them.
func (s *Store) SearchMailbox(ctx context.Context, account, mailbox uint64, t Term) (found uidset.Set, modseq uint64, err error) {
	t = t.prepared()
	if err := s.findWords(ctx, account, t.texts(nil)); err != nil {
		return nil, 0, err
	}
	// Some of it is less work now.
	t = t.prepared()
	q := &query{account: account, args: []any{mailbox, account}}
	condition, exact := t.where(q)
	known := t.known()
	if known < math.MaxUint64 {
		condition = "(t.message_id > " + strconv.FormatUint(known, 10) + " OR " + condition + ")"
	}
	if !exact {
		known = 0
	}
	from := "mailbox_messages t"
	if q.messages {
		from += " JOIN messages m ON m.id = t.message_id"
	}
	rows, err := s.db.QueryContext(ctx, "SELECT t.uid, t.modseq, t.message_id FROM "+from+" WHERE t.mailbox_id = "+ownMailbox+" AND "+condition+" ORDER BY t.uid", q.args...)
	if err != nil {
		return nil, 0, err
	}
	var uid uint32
	var changed, id uint64
	var unsure []uint32
	into := []any{&uid, &changed, &id}
	if err := scanAll(rows, func() error {
		if err := rows.Scan(into...); err != nil {
			return err
		}
		if id > known {
			unsure = append(unsure, uid)
			return nil
		}
		found.Add(uid)
		modseq = max(modseq, changed)
		return nil
	}); err != nil {
		return nil, 0, err
	}
	var others uidset.Set
	for part := range slices.Chunk(unsure, searchAtOnce) {
		fit, changed, _, err := s.lookAtSome(ctx, t, false, "t.uid IN ("+marks(len(part), "?")+")", append([]any{mailbox, account}, values(part)...))
		if err != nil {
			return nil, 0, err
		}
		others, modseq = append(others, fit...), max(modseq, changed)
	}
	for after, more := uint32(0), true; more; {
		var fit uidset.Set
		var changed uint64
		if fit, changed, after, err = s.lookAtSome(ctx, t, true, "t.uid > ?", []any{mailbox, account, after}); err != nil {
			return nil, 0, err
		}
		others, modseq, more = append(others, fit...), max(modseq, changed), after > 0
	}
	if len(others) > 0 {
		found = uidset.Of(append(found, others...)...)
	}
	return found, modseq, nil
}

// searchAtOnce is how many messages are read from the database together to look at.
var searchAtOnce = 1000

// lookAtSome looks at the first searchAtOnce messages for which a condition is true, with \Deleted
// or without. next is the UID of the last one, or 0 when there are no more.
func (s *Store) lookAtSome(ctx context.Context, t Term, deleted bool, condition string, args []any) (found uidset.Set, modseq uint64, next uint32, err error) {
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
	rows, err := s.db.QueryContext(ctx, "SELECT t.uid, t.flags, t.keywords, t.modseq, t.message_id, t.thread_id, t.received_at, "+columns+" FROM "+from+
		" WHERE t.mailbox_id = "+ownMailbox+" AND "+condition+" ORDER BY t.uid LIMIT ?", append(args, searchAtOnce)...)
	if err != nil {
		return nil, 0, 0, err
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
		return nil, 0, 0, err
	}
	fits, err := lookAt(list, t)
	if err != nil {
		return nil, 0, 0, err
	}
	for i, c := range list {
		if fits[i] {
			found.Add(c.UID)
			modseq = max(modseq, c.ModSeq)
		}
	}
	if len(list) == searchAtOnce {
		next = list[len(list)-1].UID
	}
	return found, modseq, next, nil
}

// lookAt tells of each message whether it fits. Reading the messages themselves goes
// together, because that is the most work.
func lookAt(list []*candidate, t Term) ([]bool, error) {
	fits := make([]bool, len(list))
	count := 1
	if t.needs > needsRow {
		count = readAtOnce
	}
	return fits, readAll(list, count, func(i int, c *candidate) (err error) {
		fits[i], err = c.fits(&t)
		return err
	})
}

// readAtOnce is how many messages a search reads at the same time.
const readAtOnce = 8

// readAll does something with every message, with at most count at the same time, and lets go of
// what was read for it.
func readAll(list []*candidate, count int, do func(i int, c *candidate) error) error {
	count = min(count, runtime.GOMAXPROCS(0), len(list)/8+1)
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
				err := do(i, list[i])
				list[i].close()
				if err != nil && !errors.Is(err, blob.ErrNotFound) {
					// Without its file nothing can be found in a message, and that is all.
					failed.Store(&err)
					return
				}
				list[i].forget()
			}
		})
	}
	workers.Wait()
	if err := failed.Load(); err != nil {
		return *err
	}
	return nil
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
	// texts are those of textOf.
	texts map[words.Kind]string
}

func (c *candidate) close() {
	if c.file != nil {
		c.file.Close()
	}
}

// forget lets go of what takes much memory.
func (c *candidate) forget() { c.content, c.parts, c.file, c.header, c.texts = nil, nil, nil, nil, nil }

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
	if t.found != nil && c.ID <= t.found.last {
		if _, in := slices.BinarySearch(t.found.ids, c.ID); !in || t.found.exact {
			return in, nil
		}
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
	for _, kind := range kindsOf[t.Test] {
		text, err := c.textOf(kind)
		if err != nil || strings.Contains(text, t.Text) {
			return err == nil, err
		}
	}
	return false, nil
}

// kindsOf are the texts to look in.
var kindsOf = map[Test][]words.Kind{InBody: {words.Body}, InText: {words.Header, words.Body}, InMessage: {words.People, words.Body}}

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

// maxSearchedText is how much of one part is read to look in, and of one message is looked in.
// Nobody writes a text as long; this is for a file that says it is one.
const maxSearchedText, maxSearched = 4 << 20, 1 << 20

// textOf gives a text of the message, ready to look in. The index of words is made of it as well,
// so when it changes words.Version has to go up.
func (c *candidate) textOf(kind words.Kind) (string, error) {
	if text, ok := c.texts[kind]; ok {
		return text, nil
	}
	if err := c.readParts(); err != nil {
		return "", err
	}
	var b strings.Builder
	switch kind {
	case words.Body:
		if err := c.readText(&b, c.parts.Body); err != nil {
			return "", err
		}
	case words.People:
		if c.parts.Subject != nil {
			addText(&b, *c.parts.Subject)
		}
		for _, field := range []string{"from", "to", "cc", "bcc"} {
			addText(&b, addressText(c.parts, field))
		}
	case words.Header:
		if err := c.readHeader(); err != nil {
			return "", err
		}
		for _, f := range c.header {
			value := message.DecodeWords(f.Value())
			if strings.EqualFold(f.Name, "message-id") {
				id, _ := contentField(c.parts, "message-id")
				value = *cmp.Or(id, &value)
			}
			if isForPrograms(f.Name) || isOwnField(f.Name) && len(value) > maxOwnField {
				value = ""
			}
			addText(&b, f.Name+": "+value)
		}
	}
	if c.texts == nil {
		c.texts = map[words.Kind]string{}
	}
	c.texts[kind] = b.String()
	return c.texts[kind], nil
}

// addText adds a text to look in. The line break keeps the end of one and the start of the next
// apart.
func addText(b *strings.Builder, text string) {
	text = foldText(text)
	if left := maxSearched - b.Len(); len(text) > left {
		text = strings.ToValidUTF8(text[:max(left, 0)], "")
	}
	b.WriteString(text + "\n")
}

// isForPrograms tells whether the value of a field of the header is of no use to somebody who looks
// for a text in all of it: those that servers write for each other, with codes that no other
// message has. In the index these would take more than all other words.
func isForPrograms(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "arc-") || slices.Contains([]string{
		"received", "x-received", "received-spf", "return-path", "dkim-signature", "domainkey-signature", "authentication-results",
		"in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding", "feedback-id", "list-unsubscribe",
		"list-unsubscribe-post", "autocrypt",
	}, name)
}

// maxOwnField is how long the value of a field is that a program made up. A longer one is a code
// for that program.
const maxOwnField = 80

func isOwnField(name string) bool { return len(name) > 2 && strings.EqualFold(name[:2], "x-") }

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
		addText(b, name)
	}
	if !strings.HasPrefix(p.Type, "text/") || b.Len() >= maxSearched {
		return nil
	}
	text, err := c.partText(p)
	if err != nil {
		return err
	}
	addText(b, text)
	return nil
}

// BodyText gives the texts in the body of a message, as somebody reads them, until yield gives
// false. There are none when the message is gone meanwhile.
func (s *Store) BodyText(ctx context.Context, e Email, yield func(text string) bool) error {
	c := &candidate{s: s, ctx: ctx, parts: e.Content}
	c.Blob = e.Blob
	defer c.close()
	var read func(p *message.Part) (more bool, err error)
	read = func(p *message.Part) (bool, error) {
		for _, part := range p.Parts {
			if more, err := read(part); !more || err != nil {
				return false, err
			}
		}
		if p.Message != nil {
			return read(p.Message.Body)
		}
		if !strings.HasPrefix(p.Type, "text/") {
			return true, nil
		}
		text, err := c.partText(p)
		return err == nil && yield(text), err
	}
	_, err := read(e.Content.Body)
	if errors.Is(err, blob.ErrNotFound) {
		return nil
	}
	return err
}

// partText gives the text of a part as somebody reads it.
func (c *candidate) partText(p *message.Part) (string, error) {
	if err := c.open(); err != nil {
		return "", err
	}
	text, err := p.Text(c.file, maxSearchedText)
	if err == nil && p.Type == "text/html" {
		text = message.HTMLText(strings.NewReader(text))
	}
	return text, err
}
