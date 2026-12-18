// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// maxRanges is of how many ranges of messages the store reads at once.
const maxRanges = 200

// fetchAtOnce is of how many messages the rows are read together, by how much is in them.
var fetchAtOnce = map[store.Detail]int{store.FlagsOnly: 5000, store.WithMessage: 500, store.WithContent: 100}

// item is one thing that FETCH tells of a message. write adds its name and its value.
type item struct {
	name string
	// detail is what the store has to read for it, and file tells that the message itself is
	// needed.
	detail store.Detail
	file   bool
	// sees: who reads this has seen the message.
	sees bool
	// check tells whether it can be written at all, when that is not certain.
	check func(m *fetched) error
	write func(m *fetched) error
}

// fetched is a message that FETCH is telling about.
type fetched struct {
	*telling
	store.MailboxMessage
	seq uint32

	// What was read of it so far. start is the first part of the file.
	parts *message.Content
	file  blob.File
	start []byte
}

func (c *conn) fetch(ctx context.Context, p *parser, _ string) (string, error) {
	return c.fetchItems(ctx, p, false)
}

func (c *conn) fetchUIDs(ctx context.Context, p *parser, _ string) (string, error) {
	return c.fetchItems(ctx, p, true)
}

func (c *conn) fetchItems(ctx context.Context, p *parser, byUID bool) (string, error) {
	p.space()
	which := p.numbers()
	p.space()
	items := p.items()
	var since *uint64
	vanished := false
	if p.take(' ') {
		p.list(func() {
			switch name := p.keyword(); name {
			case "CHANGEDSINCE":
				p.space()
				n := p.number64()
				since = &n
			case "VANISHED":
				vanished = true
			default:
				p.fail("FETCH does not know " + printable(name))
			}
		})
	}
	if vanished && (!byUID || !c.qresync || since == nil) {
		p.fail("VANISHED is for UID FETCH with CHANGEDSINCE, after ENABLE QRESYNC")
	}
	if err := p.end(); err != nil {
		return "", err
	}
	has := func(name string) bool { return slices.ContainsFunc(items, func(i item) bool { return i.name == name }) }
	if (byUID || c.qresync) && !has("UID") {
		items = slices.Insert(items, 0, simpleItem("UID"))
	}
	if since != nil && !has("MODSEQ") {
		items = append(items, simpleItem("MODSEQ"))
	}
	uids, err := c.selection(which, byUID)
	if err != nil {
		return "", err
	}
	if has("MODSEQ") {
		if err := c.tellModSeqs(ctx); err != nil {
			return "", err
		}
	}
	if since != nil {
		changes, err := c.Store.MailboxChanges(ctx, c.user.Account, c.box.id, *since)
		if errors.Is(err, store.ErrNotFound) {
			return "", errMailboxGone
		}
		if err != nil {
			return "", err
		}
		if vanished {
			if err := c.tellVanished(changes.Expunged, which.set(c.box.view.uids.Last())); err != nil {
				return "", err
			}
		}
		changed := make([]uidset.Range, len(changes.Changed))
		for i, m := range changes.Changed {
			changed[i] = uidset.Range{First: m.UID, Last: m.UID}
		}
		uids = uids.Intersect(uidset.Of(changed...))
	}
	return c.tellMessages(ctx, c.box.view.seqs(uids), items, has("FLAGS"), has("MODSEQ"))
}

// request is what a FETCH asks of every message.
type request struct {
	items []item
	// detail and file are what the items need together, and sees tells that this gives \Seen.
	detail     store.Detail
	file, sees bool
	// flags and modseq: the client asks for these.
	flags, modseq bool
}

// telling is the answer about some of the messages of a FETCH. Of a large FETCH there are
// several at work at the same time, and each writes when it is its turn.
type telling struct {
	*conn
	ctx context.Context
	*request
	seqs uidset.Set
	// out is what is not written yet. It goes after the out of the connection, and keywords are
	// those that the client has to know before it.
	out      []byte
	keywords []string
	// turn is closed when all that comes before this is written, and done when this is ready.
	turn, done chan struct{}

	// blobs opens the messages, when the items need them.
	blobs *store.BlobBatch

	// gone is how many messages are not there any more.
	gone, unreadable int
	// broken is why nothing can be written any more, and err why this stopped.
	broken, err error
}

// tellAhead is how many parts of an answer are worked on at once, and waitingMax is how much of
// one waits in memory for its turn.
const (
	tellAhead  = 8
	waitingMax = 256 << 10
)

// tellMessages answers a FETCH.
func (c *conn) tellMessages(ctx context.Context, seqs uidset.Set, items []item, flags, modseq bool) (string, error) {
	r := &request{items: items, flags: flags, modseq: modseq}
	for _, i := range items {
		r.detail, r.file, r.sees = max(r.detail, i.detail), r.file || i.file, r.sees || i.sees
	}
	if r.file {
		r.detail = max(r.detail, store.WithMessage)
	}
	r.sees = r.sees && !c.box.readOnly
	var parts []*telling
	for part := range seqs.Chunks(fetchAtOnce[r.detail], maxRanges) {
		parts = append(parts, &telling{conn: c, request: r, seqs: part})
	}

	ahead := tellAhead
	if r.sees {
		// Giving \Seen changes what the connection knows of the mailbox, so it goes one by one.
		ahead = 1
	}
	var others group.Group
	defer others.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	gone, unreadable, started := 0, 0, 0
	for i, t := range parts {
		own := started == i
		if own {
			started++
			t.prepare(ctx)
		}
		for started < min(i+ahead, len(parts)) && c.startHelper(ctx, &others, parts[started]) {
			started++
		}
		close(t.turn)
		if own {
			t.err = t.tell()
		} else {
			<-t.done
		}
		c.tellKeywords(t.keywords)
		if len(t.out) >= flushAt {
			t.err = cmp.Or(t.err, t.flushIfFull())
		}
		c.out = append(c.out, t.out...)
		if t.err != nil {
			return "", t.err
		}
		gone, unreadable = gone+t.gone, unreadable+t.unreadable
		parts[i] = nil
		if err := c.flushIfFull(); err != nil {
			return "", err
		}
	}
	switch {
	case unreadable > 0:
		return "", no("SERVERBUG", "Some of the messages cannot be read")
	case gone > 0:
		return expungeIssued, nil
	}
	return "", nil
}

// startHelper begins on a part of an answer before its turn, unless the server is doing enough
// at the same time already.
func (c *conn) startHelper(ctx context.Context, others *group.Group, t *telling) bool {
	select {
	case c.helpers <- struct{}{}:
	default:
		return false
	}
	t.prepare(ctx)
	others.Go(func() {
		defer func() { <-c.helpers }()
		// Also after a panic, and then err stays as it is here.
		defer close(t.done)
		t.err = errPanic
		t.err = t.tell()
	})
	return true
}

func (t *telling) prepare(ctx context.Context) {
	t.ctx, t.turn, t.done = ctx, make(chan struct{}), make(chan struct{})
}

// tell writes what the client asked about the messages, and leaves the last of it in out.
func (t *telling) tell() error {
	var start []byte
	if t.file {
		buffer := startBuffers.Get().(*[]byte)
		defer startBuffers.Put(buffer)
		start = *buffer
	}
	list, err := t.messages(t.ctx, t.box.view.cover(t.seqs), t.detail, t.seqs.Len())
	if err != nil {
		return err
	}
	t.gone = t.seqs.Len() - len(list)
	if t.file {
		ids := make([]blob.ID, len(list))
		for i := range list {
			ids[i] = list[i].Blob.ID
		}
		t.blobs = t.Store.OpenBlobs(ids)
		defer t.blobs.Close()
	}
	var seen map[uint32]bool
	if t.sees {
		if seen, err = t.setSeen(t.ctx, list); err != nil {
			return err
		}
	}
	if t.flags || t.sees {
		t.keywords = keywordsOf(list)
	}
	m := new(fetched)
	for i := range list {
		*m = fetched{telling: t, MailboxMessage: list[i], start: start[:0]}
		if m.seq = t.box.view.seq(m.UID); m.seq == 0 {
			continue
		}
		if err := m.tell(seen[m.UID]); err != nil {
			return err
		}
		if err := t.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// flushIfFull writes when there is much to write and it is the turn of this part. It waits for
// that when there is very much.
func (t *telling) flushIfFull() error {
	if len(t.out) < flushAt {
		return nil
	}
	select {
	case <-t.turn:
	default:
		if len(t.out) < waitingMax {
			return nil
		}
		select {
		case <-t.turn:
		case <-t.ctx.Done():
			t.broken = t.ctx.Err()
			return t.broken
		}
	}
	t.tellKeywords(t.keywords)
	if t.broken = t.flush(); t.broken == nil {
		t.broken = t.write(t.out)
	}
	t.out = t.out[:0]
	return t.broken
}

// tell writes what the client asked about the message. seen: it got \Seen by this.
func (m *fetched) tell(seen bool) error {
	defer m.close()
	// Before the answer begins, because after that nothing can go wrong any more.
	if err := m.prepare(); err != nil {
		if !errors.Is(err, blob.ErrNotFound) {
			return err
		}
		m.Log.Error("a message is not in the blob store", "account", m.user.Account, "message", m.ID, "blob", m.Blob.ID.String())
		m.unreadable++
		return nil
	}
	m.out = append(strconv.AppendUint(append(m.out, "* "...), uint64(m.seq), 10), " FETCH ("...)
	for i, item := range m.items {
		if i > 0 {
			m.out = append(m.out, ' ')
		}
		if err := item.write(m); err != nil {
			return m.halfway(err)
		}
	}
	if seen {
		if !m.flags {
			m.out = appendFlags(append(m.out, ' '), &m.MailboxMessage)
		}
		if m.condstore && !m.modseq {
			m.out = fmt.Appendf(m.out, " MODSEQ (%d)", m.ModSeq)
		}
	}
	m.out = append(m.out, ")\r\n"...)
	return nil
}

// halfway is for an error after a part of an answer went out already: the client counts on
// the rest, so this is the end of the connection.
func (m *fetched) halfway(err error) error {
	m.out = nil
	if m.broken != nil {
		return m.broken
	}
	m.Log.Error("reading a message failed halfway", "account", m.user.Account, "error", err)
	return errPanic
}

// messages reads messages of the open mailbox, also those with \Deleted, in the order of
// their UIDs. count is how many there should be.
func (c *conn) messages(ctx context.Context, uids uidset.Set, detail store.Detail, count int) ([]store.MailboxMessage, error) {
	list, err := c.Store.MailboxMessages(ctx, c.user.Account, c.box.id, uids, false, detail, count)
	if err != nil || len(list) == count {
		return list, err
	}
	deleted, err := c.Store.MailboxMessages(ctx, c.user.Account, c.box.id, uids, true, detail, count-len(list))
	if err != nil || len(deleted) == 0 {
		return list, err
	}
	list = append(list, deleted...)
	slices.SortStableFunc(list, func(a, b store.MailboxMessage) int { return int(int64(a.UID) - int64(b.UID)) })
	// One that got \Deleted between the two is in both, and the second one is newer.
	slices.Reverse(list)
	list = slices.CompactFunc(list, func(a, b store.MailboxMessage) bool { return a.UID == b.UID })
	slices.Reverse(list)
	return list, nil
}

// setSeen gives \Seen to the messages that do not have it, and tells which those were.
func (c *conn) setSeen(ctx context.Context, list []store.MailboxMessage) (map[uint32]bool, error) {
	var uids uidset.Set
	for _, m := range list {
		if m.Flags&store.Seen == 0 {
			uids.Add(m.UID)
		}
	}
	if len(uids) == 0 {
		return nil, nil
	}
	var result store.FlagResult
	if err := c.change(ctx, func(ctx context.Context) (err error) {
		result, err = c.Store.ChangeMailboxFlags(ctx, c.user.Account, c.box.id, uids, store.MailboxFlags{FlagChange: store.FlagChange{Add: store.Seen}})
		return err
	}); err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	i := 0
	for _, m := range result.Messages {
		for list[i].UID != m.UID {
			i++
		}
		list[i].Flags, list[i].Keywords, list[i].Deleted, list[i].ModSeq = m.Flags, m.Keywords, m.Deleted, m.ModSeq
		seen[m.UID] = true
	}
	return seen, nil
}

// startSize is how much of a message is read at first: for most the whole header.
const startSize = 16 << 10

var startBuffers = sync.Pool{New: func() any {
	b := make([]byte, 0, startSize)
	return &b
}}

// prepare reads what the items need.
func (m *fetched) prepare() (err error) {
	if m.detail >= store.WithContent {
		if m.parts, err = m.Store.MessageContent(m.ctx, m.MailboxMessage); err != nil {
			return err
		}
	}
	if m.telling.file {
		if m.file, err = m.blobs.Open(m.ctx, m.Blob.ID); err != nil {
			return err
		}
		if m.start, err = m.read(m.start, 0, min(m.Blob.Size, startSize)); err != nil {
			return err
		}
	}
	for _, i := range m.items {
		if i.check != nil {
			if err := i.check(m); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *fetched) close() {
	if m.file != nil {
		m.file.Close()
		m.file = nil
	}
}

// read adds bytes of the message to out.
func (m *fetched) read(out []byte, from, n int64) ([]byte, error) {
	at := len(out)
	out = slices.Grow(out, int(n))[:at+int(n)]
	if from+n <= int64(len(m.start)) {
		copy(out[at:], m.start[from:])
		return out, nil
	}
	if read, err := m.file.ReadAt(out[at:], from); int64(read) < n {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return out[:at], err
	}
	return out, nil
}

// headerEnd gives where the header of the message ends, after the empty line below it.
func (m *fetched) headerEnd() (int64, error) {
	text := m.start
	for {
		if bytes.HasPrefix(text, []byte("\r\n")) {
			return 2, nil
		}
		if i := bytes.Index(text, []byte("\r\n\r\n")); i >= 0 {
			return int64(i) + 4, nil
		}
		have := int64(len(text))
		if have == m.Blob.Size {
			return have, nil
		}
		var err error
		if text, err = m.read(slices.Clip(text), have, min(m.Blob.Size-have, max(have, startSize))); err != nil {
			return 0, err
		}
	}
}

// span is a piece of the message.
type span struct{ start, end int64 }

// partial is what a client asks of a larger text: count bytes from start.
type partial struct{ start, count int64 }

// literal writes a piece of the message, or what part asks of it.
func (m *fetched) literal(s span, part *partial) error {
	if part != nil {
		m.out = fmt.Appendf(m.out, "<%d>", part.start)
		s.start = min(s.end, s.start+part.start)
		s.end = min(s.end, s.start+part.count)
	}
	m.out = fmt.Appendf(m.out, " {%d}\r\n", s.end-s.start)
	for s.start < s.end {
		n := min(s.end-s.start, flushAt)
		var err error
		at := len(m.out)
		if m.out, err = m.read(m.out, s.start, n); err != nil {
			return err
		}
		withoutNUL(m.out[at:])
		s.start += n
		if err := m.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// text writes text that is in memory as a literal, or what part asks of it.
func (m *fetched) text(text []byte, part *partial) {
	if part != nil {
		m.out = fmt.Appendf(m.out, "<%d>", part.start)
		text = text[min(int64(len(text)), part.start):]
		text = text[:min(int64(len(text)), part.count)]
	}
	withoutNUL(text)
	m.out = append(fmt.Appendf(m.out, " {%d}\r\n", len(text)), text...)
}

// withoutNUL takes the bytes that are 0 out of a text, because they may not be in one (RFC
// 9051, 4.3), and for many programs it ends there. BINARY gives them as they are.
func withoutNUL(text []byte) {
	for {
		i := bytes.IndexByte(text, 0)
		if i < 0 {
			return
		}
		text[i] = 0x80
		text = text[i+1:]
	}
}

// find gives the part with a number such as 1.2, or nil.
func (m *fetched) find(path []uint32) *message.Part { return findPart(m.parts, path) }

func findPart(c *message.Content, path []uint32) *message.Part {
	for c != nil {
		part := c.Body
		// Numbers go through the parts of a multipart. What is none is part 1 of its message.
		if !part.Multipart() {
			if path[0] != 1 {
				return nil
			}
			path = path[1:]
		} else {
			for part.Multipart() && len(path) > 0 {
				if path[0] > uint32(len(part.Parts)) {
					return nil
				}
				part, path = part.Parts[path[0]-1], path[1:]
			}
		}
		if len(path) == 0 {
			return part
		}
		// And on in the message that is in the part.
		c = part.Message
	}
	return nil
}

// section is what is between the brackets of BODY[...].
type section struct {
	path []uint32
	// what is HEADER, HEADER.FIELDS, HEADER.FIELDS.NOT, TEXT or MIME, or empty for all of it.
	what   string
	fields []string
}

// name writes the section as the client did.
func (s *section) name(c *conn) string {
	var out []byte
	for i, n := range s.path {
		if i > 0 {
			out = append(out, '.')
		}
		out = fmt.Append(out, n)
	}
	if s.what != "" {
		if len(s.path) > 0 {
			out = append(out, '.')
		}
		out = append(out, s.what...)
	}
	if len(s.fields) > 0 {
		out = append(out, " ("...)
		for i, f := range s.fields {
			if i > 0 {
				out = append(out, ' ')
			}
			if strings.IndexFunc(f, func(r rune) bool { return r > '~' || !isAstring(byte(r)) }) >= 0 {
				out = c.quote(out, f)
			} else {
				out = append(out, f...)
			}
		}
		out = append(out, ')')
	}
	return string(out)
}

// locate finds where a section is, and ok false when there is no such part. For a list of
// fields it is the header they are in.
func (m *fetched) locate(s *section) (where span, ok bool, err error) {
	header := s.what != "" && s.what != "TEXT"
	if len(s.path) == 0 {
		if s.what == "" {
			return span{0, m.Blob.Size}, true, nil
		}
		end, err := m.headerEnd()
		if header {
			return span{0, end}, true, err
		}
		return span{end, m.Blob.Size}, true, err
	}
	part := m.find(s.path)
	if part == nil {
		return span{}, false, nil
	}
	if s.what == "" {
		return span{part.Start, part.End}, true, nil
	}
	if s.what != "MIME" {
		if part.Message == nil {
			return span{}, false, nil
		}
		part = part.Message.Body
	}
	if header {
		return span{part.Header, part.Start}, true, nil
	}
	return span{part.Start, part.End}, true, nil
}

// body writes a section.
func (m *fetched) body(s *section, part *partial) error {
	where, ok, err := m.locate(s)
	if err != nil {
		return err
	}
	if !ok {
		m.out = append(m.out, " NIL"...)
		return nil
	}
	if len(s.fields) == 0 {
		return m.literal(where, part)
	}
	header, err := m.read(nil, where.start, where.end-where.start)
	if err != nil {
		return err
	}
	m.text(pickFields(header, s.fields, s.what == "HEADER.FIELDS.NOT"), part)
	return nil
}

// pickFields gives the fields of a header that are in a list, or with not the others, and
// the empty line below them.
func pickFields(header []byte, fields []string, not bool) []byte {
	out := header[:0]
	take := false
	for len(header) > 0 {
		line := header
		if i := bytes.IndexByte(header, '\n'); i >= 0 {
			line = header[:i+1]
		}
		header = header[len(line):]
		if line[0] != ' ' && line[0] != '\t' {
			name, _, isField := bytes.Cut(line, []byte(":"))
			name = bytes.TrimRight(name, " \t")
			take = isField && not != slices.ContainsFunc(fields, func(f string) bool { return len(f) == len(name) && strings.EqualFold(f, string(name)) })
		}
		if take {
			out = append(out, line...)
		}
	}
	return append(out, "\r\n"...)
}

// binary writes the content of a part without its encoding (RFC 3516).
func (m *fetched) binary(path []uint32, part *partial) error {
	where, encoding, ok := m.content(path)
	if !ok {
		m.out = append(m.out, " NIL"...)
		return nil
	}
	decoded := func() io.Reader {
		return message.Decode(io.NewSectionReader(m.file, where.start, where.end-where.start), encoding)
	}
	size, err := io.Copy(io.Discard, decoded())
	if err != nil {
		return err
	}
	from := decoded()
	if part != nil {
		m.out = fmt.Appendf(m.out, "<%d>", part.start)
		skipped, err := io.CopyN(io.Discard, from, part.start)
		if err != nil && err != io.EOF {
			return err
		}
		size = min(size-skipped, part.count)
	}
	m.out = fmt.Appendf(m.out, " ~{%d}\r\n", size)
	for size > 0 {
		n := min(size, flushAt)
		at := len(m.out)
		m.out = slices.Grow(m.out, int(n))[:at+int(n)]
		if _, err := io.ReadFull(from, m.out[at:]); err != nil {
			return err
		}
		size -= n
		if err := m.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// content gives where the content of a part is, and its encoding.
func (m *fetched) content(path []uint32) (where span, encoding string, ok bool) {
	if len(path) == 0 {
		return span{0, m.Blob.Size}, "", true
	}
	part := m.find(path)
	if part == nil {
		return span{}, "", false
	}
	return span{part.Start, part.End}, part.Encoding, true
}

func (m *fetched) binarySize(path []uint32) error {
	where, encoding, ok := m.content(path)
	size := int64(0)
	if ok {
		var err error
		if size, err = io.Copy(io.Discard, message.Decode(io.NewSectionReader(m.file, where.start, where.end-where.start), encoding)); err != nil {
			return err
		}
	}
	m.out = fmt.Appendf(m.out, " %d", size)
	return nil
}
