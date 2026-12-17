// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// This file has the extensions of RFC 5703: foreverypart and break, the tests with :mime,
// replace, enclose and extracttext.

// Changed is a message a script changed: its header, and its body when replace or enclose
// made a new one. Body reads from the message the script ran on, so that has to stay open.
type Changed struct {
	Header message.Header
	// Body is the new body, of BodySize bytes; nil when it is that of the message.
	Body     io.ReaderAt
	BodySize int64
}

// WriteTo writes the message; body is the body it came with.
func (c *Changed) WriteTo(w io.Writer, body io.Reader) error {
	for _, field := range c.Header {
		if _, err := w.Write(field.Raw); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\r\n"); err != nil {
		return err
	}
	if c.Body != nil {
		body = io.NewSectionReader(c.Body, 0, c.BodySize)
	}
	_, err := io.Copy(w, body)
	return err
}

// Size is how many bytes WriteTo writes, with a body of bodySize when it is that of the
// message.
func (c *Changed) Size(bodySize int64) int64 {
	size := int64(2)
	for _, field := range c.Header {
		size += int64(len(field.Raw))
	}
	if c.Body != nil {
		bodySize = c.BodySize
	}
	return size + bodySize
}

// piece is a part of a message that a script changed: bytes of another one, or new ones.
type piece struct {
	r      io.ReaderAt // nil: data
	off, n int64
	data   []byte
}

func (p piece) size() int64 {
	if p.r == nil {
		return int64(len(p.data))
	}
	return p.n
}

// patched is a message put together from pieces.
type patched struct {
	pieces []piece
	size   int64
}

func newPatched(pieces []piece) *patched {
	p := &patched{}
	for _, pc := range pieces {
		if pc.size() > 0 {
			p.pieces = append(p.pieces, pc)
			p.size += pc.size()
		}
	}
	return p
}

func (p *patched) ReadAt(b []byte, off int64) (int, error) {
	n, at := 0, int64(0)
	for _, pc := range p.pieces {
		size := pc.size()
		if off >= at+size || n == len(b) {
			at += size
			continue
		}
		within := off - at
		want := int(min(int64(len(b)-n), size-within))
		if pc.r == nil {
			copy(b[n:n+want], pc.data[within:])
		} else if got, err := pc.r.ReadAt(b[n:n+want], pc.off+within); got < want {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return n + got, err
		}
		n += want
		off += int64(want)
		at += size
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// slice gives n bytes of r from off as pieces; those of a patched message are its own.
func slice(r io.ReaderAt, off, n int64) []piece {
	if n <= 0 {
		return nil
	}
	p, ok := r.(*patched)
	if !ok {
		return []piece{{r: r, off: off, n: n}}
	}
	var list []piece
	at := int64(0)
	for _, pc := range p.pieces {
		size := pc.size()
		start, end := max(off, at), min(off+n, at+size)
		if start < end {
			if pc.r == nil {
				list = append(list, piece{data: pc.data[start-at : end-at]})
			} else {
				list = append(list, piece{r: pc.r, off: pc.off + start - at, n: end - start})
			}
		}
		at += size
	}
	return list
}

// view is the message as it is now, read as a whole.
type view struct {
	r               io.ReaderAt
	size, bodyStart int64
	content         *message.Content
}

// view gives the message as it is now: as it came, or with the header and the body the script
// made.
func (r *runner) view() (*view, error) {
	if r.current != nil {
		return r.current, nil
	}
	m := r.in.Message
	v := &view{r: m.Bytes, size: m.Size, bodyStart: m.BodyStart, content: m.Content}
	if r.edited || r.newBody != nil || m.Bytes == nil {
		var head bytes.Buffer
		for _, field := range r.header {
			head.Write(field.Raw)
		}
		head.WriteString("\r\n")
		message := newPatched(append([]piece{{data: head.Bytes()}}, r.bodyPieces()...))
		v = &view{r: message, size: message.size, bodyStart: int64(head.Len())}
	}
	if v.content == nil {
		content, err := message.Parse(io.NewSectionReader(v.r, 0, v.size))
		if err != nil {
			return nil, err
		}
		v.content = content
	}
	r.current = v
	return v, nil
}

// bodyPieces gives the body as it is now.
func (r *runner) bodyPieces() []piece {
	if r.newBody != nil {
		return r.newBody.pieces
	}
	m := r.in.Message
	if m.Bytes == nil {
		return nil
	}
	return slice(m.Bytes, m.BodyStart, m.Size-m.BodyStart)
}

// changed gives the message as the script made it; nil when it did not change it.
func (r *runner) changed() *Changed {
	if !r.edited && r.newBody == nil {
		return nil
	}
	c := &Changed{Header: r.header}
	if r.newBody != nil {
		c.Body, c.BodySize = r.newBody, r.newBody.size
	}
	return c
}

// loop is a foreverypart that runs.
type loop struct {
	name string
	// base is where the part is whose parts it goes through, as the numbers of the parts on
	// the way from the top of the message; path is where the current part is under it.
	base, path []int
	// skip: replace took the place of the current part, so its parts are gone.
	skip bool
}

func (l *loop) at() []int { return append(slices.Clone(l.base), l.path...) }

// loop gives the inner foreverypart that runs, or nil.
func (r *runner) loop() *loop {
	if len(r.loops) == 0 {
		return nil
	}
	return r.loops[len(r.loops)-1]
}

// children gives the parts in a part: those of a multipart, or the message in a message.
func children(p *message.Part) []*message.Part {
	if p == nil {
		return nil
	}
	if p.Message != nil {
		if p.Message.Body == nil {
			return nil
		}
		return []*message.Part{p.Message.Body}
	}
	return p.Parts
}

func partAt(v *view, path []int) *message.Part {
	p := v.content.Body
	for _, i := range path {
		list := children(p)
		if i >= len(list) {
			return nil
		}
		p = list[i]
	}
	return p
}

// forEveryPart runs a block for each part in the message, or in the current part of the loop
// around it: depth first, each part before the parts in it.
func (r *runner) forEveryPart(f *frame, cmd *Command) (control, error) {
	l := &loop{name: cmd.read.str("name")}
	if outer := r.loop(); outer != nil {
		l.base = outer.at()
	}
	r.loops = append(r.loops, l)
	defer func() { r.loops = r.loops[:len(r.loops)-1] }()
	for first := true; ; first = false {
		v, err := r.view()
		if err != nil {
			return goOn, err
		}
		if !next(v, l, first) {
			return goOn, nil
		}
		l.skip = false
		c, err := r.block(f, cmd.Block)
		if err != nil {
			return c, err
		}
		if c == breakHere && (r.breakTo == "" || r.breakTo == l.name) {
			r.breakTo = ""
			return goOn, nil
		}
		if c != goOn {
			return c, nil
		}
	}
}

// next moves a loop to its next part, and tells whether there is one.
func next(v *view, l *loop, first bool) bool {
	if first {
		if len(children(partAt(v, l.base))) == 0 {
			return false
		}
		l.path = []int{0}
		return true
	}
	if !l.skip && len(children(partAt(v, l.at()))) > 0 {
		l.path = append(l.path, 0)
		return true
	}
	for len(l.path) > 0 {
		last := len(l.path) - 1
		parent := partAt(v, append(slices.Clone(l.base), l.path[:last]...))
		if l.path[last]+1 < len(children(parent)) {
			l.path[last]++
			return true
		}
		l.path = l.path[:last]
	}
	return false
}

// headers gives the headers a test looks at: that of the message, or with :mime that of the
// current part, and with :anychild those of the parts in it too.
func (r *runner) headers(rd *read) ([]message.Header, error) {
	l := r.loop()
	if !rd.has("mime") || l == nil && !rd.has("anychild") {
		return []message.Header{r.header}, nil
	}
	v, err := r.view()
	if err != nil {
		return nil, err
	}
	var path []int
	if l != nil {
		path = l.at()
	}
	var list []message.Header
	var add func(path []int, p *message.Part) error
	add = func(path []int, p *message.Part) error {
		h := r.header
		if len(path) > 0 {
			if h, err = message.ParseHeader(io.NewSectionReader(v.r, p.Header, p.Start-p.Header)); err != nil {
				return err
			}
		}
		list = append(list, h)
		if rd.has("anychild") {
			for i, inner := range children(p) {
				if err := add(append(slices.Clone(path), i), inner); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if p := partAt(v, path); p != nil {
		err = add(path, p)
	}
	return list, err
}

// mimeValues gives what header :mime looks at in fields with :type, :subtype, :contenttype
// or :param (RFC 5703, 4.2).
func (r *runner) mimeValues(f *frame, rd *read, fields []message.Field) []string {
	var values []string
	names := r.tagStrings(f, rd, "param")
	for _, field := range fields {
		main, params := message.ParseParams(field.Value())
		if rd.has("param") {
			for _, name := range names {
				if v, ok := params[strings.ToLower(strings.TrimSpace(name))]; ok {
					values = append(values, v)
				}
			}
			continue
		}
		switch strings.ToLower(field.Name) {
		case "content-type":
			kind, sub, ok := strings.Cut(main, "/")
			if kind, sub = strings.TrimSpace(kind), strings.TrimSpace(sub); !ok || kind == "" || sub == "" {
				continue
			}
			switch {
			case rd.has("type"):
				values = append(values, kind)
			case rd.has("subtype"):
				values = append(values, sub)
			default:
				values = append(values, kind+"/"+sub)
			}
		case "content-disposition":
			if main == "" {
				continue
			}
			if rd.has("subtype") {
				main = ""
			}
			values = append(values, main)
		default:
			values = append(values, "")
		}
	}
	return values
}

// replace puts a text, or a MIME entity, in the place of the current part, or of the whole
// message outside a loop (RFC 5703, 5).
func (r *runner) replace(f *frame, rd *read) error {
	if err := r.action(); err != nil {
		return err
	}
	text, mime := r.one(f, rd.args[0]), rd.has("mime")
	header, body, err := entity(text, mime)
	if err != nil {
		return err
	}
	v, err := r.view()
	if err != nil {
		return err
	}
	if l := r.loop(); l != nil {
		p := partAt(v, l.at())
		if p == nil {
			return nil
		}
		var raw bytes.Buffer
		for _, field := range header {
			raw.Write(field.Raw)
		}
		raw.WriteString("\r\n")
		raw.Write(body)
		pieces := slice(v.r, v.bodyStart, p.Header-v.bodyStart)
		pieces = append(pieces, piece{data: bytes.TrimSuffix(raw.Bytes(), []byte("\r\n"))})
		r.setBody(append(pieces, slice(v.r, p.End, v.size-p.End)...))
		l.skip = true
		return nil
	}
	var h message.Header
	hasVersion := false
	for _, field := range r.header {
		name := strings.ToLower(field.Name)
		hasVersion = hasVersion || name == "mime-version"
		if strings.HasPrefix(name, "content-") {
			continue
		}
		if !mime && name == "subject" && rd.has("subject") {
			h = r.original(h, field, "Subject", "Original-Subject", message.FormatText(r.tagString(f, rd, "subject")))
			continue
		}
		if !mime && name == "from" && rd.has("from") {
			if from := mailboxList(r.tagString(f, rd, "from")); from != "" {
				h = r.original(h, field, "From", "Original-From", from)
				continue
			}
		}
		h = append(h, field)
	}
	if !mime && rd.has("subject") && !slices.ContainsFunc(h, func(f message.Field) bool { return strings.EqualFold(f.Name, "Subject") }) {
		h = append(h, newField("Subject", message.FormatText(r.tagString(f, rd, "subject"))))
	}
	if !mime && rd.has("from") && !slices.ContainsFunc(h, func(f message.Field) bool { return strings.EqualFold(f.Name, "From") }) {
		if from := mailboxList(r.tagString(f, rd, "from")); from != "" {
			h = append(h, newField("From", from))
		}
	}
	if !hasVersion {
		h = append(h, newField("MIME-Version", "1.0"))
	}
	r.header = append(h, header...)
	r.edited = true
	r.setBody([]piece{{data: body}})
	return nil
}

// original puts a new field in the place of an old one, with the old one below it under
// another name that editheader cannot change (RFC 5703, 5).
func (r *runner) original(h message.Header, old message.Field, name, kept, value string) message.Header {
	if !slices.ContainsFunc(h, func(f message.Field) bool { return strings.EqualFold(f.Name, name) }) {
		h = append(h, newField(name, value))
	}
	_, rest, _ := bytes.Cut(old.Raw, []byte(":"))
	r.system[strings.ToLower(kept)] = true
	return append(h, message.Field{Name: kept, Raw: append([]byte(kept+":"), rest...)})
}

// mailboxList writes the addresses of :from, or nothing when it has none.
func mailboxList(s string) string {
	var list []string
	for _, a := range message.ParseAddresses(s) {
		if !strings.Contains(a.Email, "@") {
			return ""
		}
		if a.Name != "" {
			list = append(list, message.FormatPhrase(a.Name)+" <"+a.Email+">")
		} else {
			list = append(list, a.Email)
		}
	}
	return strings.Join(list, ", ")
}

// entity makes the header and body of what replace puts in: the text as a MIME entity, or a
// text/plain part with it.
func entity(text string, mime bool) (message.Header, []byte, error) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	if !mime {
		var b bytes.Buffer
		w := bufio.NewWriter(&b)
		message.WriteField(w, "Content-Type", " text/plain; charset=utf-8")
		if err := message.WriteText(w, text); err != nil {
			return nil, nil, err
		}
		if err := w.Flush(); err != nil {
			return nil, nil, err
		}
		text = b.String()
	} else {
		text = strings.ReplaceAll(text, "\n", "\r\n")
		if !strings.HasSuffix(text, "\r\n") {
			text += "\r\n"
		}
	}
	header, size, err := message.ReadHeader(strings.NewReader(text))
	if err != nil {
		return nil, nil, runtimeError("replace: the text is not a MIME entity: %v", err)
	}
	return header, []byte(text[size:]), nil
}

func newField(name, value string) message.Field {
	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	message.WriteField(w, name, " "+value)
	w.Flush()
	return message.Field{Name: name, Raw: b.Bytes()}
}

// setBody makes pieces the body of the message.
func (r *runner) setBody(pieces []piece) {
	r.newBody = newPatched(pieces)
	r.current = nil
}

// enclose puts the message in a new one, as a message/rfc822 part after a text (RFC 5703, 6).
// Redirect still sends it as it was.
func (r *runner) enclose(f *frame, rd *read) error {
	if err := r.action(); err != nil {
		return err
	}
	if !r.enclosed {
		r.enclosed = true
		r.res.Redirect = r.changed()
	}
	v, err := r.view()
	if err != nil {
		return err
	}
	names := r.tagStrings(f, rd, "headers")
	var h message.Header
	for _, field := range r.header {
		if rd.has("subject") && strings.EqualFold(field.Name, "Subject") {
			continue
		}
		if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(strings.TrimSpace(n), field.Name) }) {
			h = append(h, field)
		}
	}
	has := func(name string) bool {
		return slices.ContainsFunc(h, func(f message.Field) bool { return strings.EqualFold(f.Name, name) })
	}
	if !has("Date") {
		h = append(h, newField("Date", r.in.Now.In(r.in.Zone).Format(time.RFC1123Z)))
	}
	if !has("From") && r.in.Envelope.To != "" {
		h = append(h, newField("From", r.in.Envelope.To))
	}
	if rd.has("subject") {
		h = append(h, newField("Subject", message.FormatText(r.tagString(f, rd, "subject"))))
	} else if i := slices.IndexFunc(r.header, func(f message.Field) bool { return strings.EqualFold(f.Name, "Subject") }); i >= 0 && !has("Subject") {
		h = append(h, r.header[i])
	}
	random := make([]byte, 12)
	rand.Read(random)
	boundary := "sieve-" + hex.EncodeToString(random)
	h = append(h, newField("MIME-Version", "1.0"), newField("Content-Type", `multipart/mixed; boundary="`+boundary+`"`))

	var head bytes.Buffer
	head.WriteString("--" + boundary + "\r\n")
	w := bufio.NewWriter(&head)
	message.WriteField(w, "Content-Type", " text/plain; charset=utf-8")
	text := r.one(f, rd.args[0])
	if err := message.WriteText(w, strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	head.WriteString("\r\n--" + boundary + "\r\nContent-Type: message/rfc822\r\n\r\n")
	pieces := append([]piece{{data: head.Bytes()}}, slice(v.r, 0, v.size)...)
	r.header, r.edited = h, true
	r.setBody(append(pieces, piece{data: []byte("\r\n--" + boundary + "--\r\n")}))
	// The parts the loops go through are those of the message in the new one.
	for _, l := range r.loops {
		l.base = append([]int{1, 0}, l.base...)
	}
	return nil
}

// extractText sets a variable to the text of the current part (RFC 5703, 7).
func (r *runner) extractText(f *frame, rd *read) error {
	text := ""
	if l := r.loop(); l != nil {
		v, err := r.view()
		if err != nil {
			return err
		}
		if p := partAt(v, l.at()); p != nil && len(children(p)) == 0 && strings.HasPrefix(p.Type, "text/") {
			if text, err = partText(v.r, p); err != nil {
				return err
			}
		}
	}
	if a, ok := rd.tags["first"]; ok && utf8.RuneCountInString(text) > int(a.Number) {
		text = string([]rune(text)[:a.Number])
	}
	return r.store(f, rd.args[0].Strings[0], modify(rd, text))
}

// partText gives the text of a part in UTF-8, or nothing when its encoding or character set
// is not known or not right.
func partText(r io.ReaderAt, p *message.Part) (string, error) {
	switch p.Encoding {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
	default:
		return "", nil
	}
	section, err := message.Section(r, p.Start, p.Start+min(p.End-p.Start, maxBody))
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(message.Decode(section, p.Encoding))
	if err != nil {
		return "", err
	}
	text, ok := message.DecodeText(raw, p.Charset())
	if !ok && p.End-p.Start <= maxBody {
		return "", nil
	}
	return text, nil
}
