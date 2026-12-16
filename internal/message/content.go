// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
)

// ContentVersion goes up when Parse finds something else in the same message, or the store keeps
// something else of it. What an older version found is then read again.
const ContentVersion = 3

// Limits for messages that are made to be hard to read. What is past them is one part.
const (
	maxDepth = 30
	maxParts = 1000
	// maxCaptured is how much of a text is looked at for the preview.
	maxCaptured = 64 << 10
)

// Content is what a message says about itself: what a client shows in a list, and where its
// parts are. The database keeps it as JSON, so the names are short.
type Content struct {
	// The three lists of message IDs are without < and >. Nil is a field that is not there,
	// here and below.
	MessageID  []string `json:"id,omitzero"`
	InReplyTo  []string `json:"irt,omitzero"`
	References []string `json:"ref,omitzero"`
	Subject    *string  `json:"s,omitempty"`
	// SentAt is the Date field in RFC 3339, with the time zone of the sender.
	SentAt  string    `json:"at,omitempty"`
	From    []Address `json:"f,omitzero"`
	Sender  []Address `json:"sn,omitzero"`
	ReplyTo []Address `json:"rt,omitzero"`
	To      []Address `json:"to,omitzero"`
	Cc      []Address `json:"cc,omitzero"`
	Bcc     []Address `json:"bcc,omitzero"`
	// Groups has the addresses once more of the fields with a group in them, by the name of
	// the field in lower case.
	Groups map[string][]Group `json:"g,omitempty"`
	// Preview is the start of the text, on one line.
	Preview string `json:"p,omitempty"`
	Body    *Part  `json:"b"`
	// NoFields: there is not one field in the header, so this is no message at all.
	NoFields bool `json:"-"`
}

// Part is a part of a message. The offsets are in the bytes of the whole message.
type Part struct {
	// Type is in lower case, such as text/plain.
	Type   string            `json:"t"`
	Params map[string]string `json:"tp,omitempty"`
	// Disposition is inline, attachment or empty.
	Disposition       string            `json:"d,omitempty"`
	DispositionParams map[string]string `json:"dp,omitempty"`
	// Encoding is the Content-Transfer-Encoding in lower case, empty when there is none.
	Encoding    string   `json:"e,omitempty"`
	ID          string   `json:"id,omitempty"` // without < and >
	Description string   `json:"ds,omitempty"`
	Location    string   `json:"l,omitempty"`
	Language    []string `json:"lg,omitempty"`
	MD5         string   `json:"m5,omitempty"`
	// Header is where the header of the part starts, Start where its body does and End
	// where that ends.
	Header int64 `json:"h"`
	Start  int64 `json:"a"`
	End    int64 `json:"z"`
	// Size is how many bytes the body is once it is decoded.
	Size int64 `json:"n"`
	// Lines is how many line breaks the body has before that. IMAP tells it of a text and of a
	// message in a message.
	Lines int64 `json:"ln,omitempty"`
	// Parts are the parts of a multipart.
	Parts []*Part `json:"c,omitempty"`
	// Message is the message in a message/rfc822.
	Message *Content `json:"m,omitempty"`
}

// Multipart tells whether the part has parts and no content of its own.
func (p *Part) Multipart() bool { return strings.HasPrefix(p.Type, "multipart/") }

// Charset gives the character set a text part says it has, or nothing.
func (p *Part) Charset() string { return p.Params["charset"] }

// Name gives the file name of the part, or nothing.
func (p *Part) Name() string {
	if name := p.DispositionParams["filename"]; name != "" {
		return name
	}
	return p.Params["name"]
}

// Parse reads a message. Whatever is wrong with it, it makes the best of it; the only errors
// are those of r.
func Parse(r io.Reader) (*Content, error) {
	p := &parser{r: bufio.NewReaderSize(r, 64<<10), atStart: true}
	c, _ := p.message(0)
	if !errors.Is(p.err, io.EOF) {
		return nil, p.err
	}
	return c, nil
}

// delimiter is what ends a part: the line of a boundary, or the end of the message.
type delimiter struct {
	// level is the index in boundaries; -1 at the end of the message.
	level   int
	closing bool
	// before is where the part ends: the line break before a boundary is of the boundary.
	before int64
	// lines is how many line breaks there are up to there.
	lines int64
}

type parser struct {
	r *bufio.Reader
	// line is the last line that was read, with its line break, or a piece of a long one.
	// It is only valid until the next one.
	line []byte
	// atStart tells whether line is the start of a line.
	atStart bool
	// offset is where the line after line starts.
	offset int64
	// textEnd is where the line before line ends, without its line break.
	textEnd, lastTextEnd int64
	ended                bool // the last line that was read had a line break
	// lines is how many line breaks were read.
	lines int64
	err   error

	boundaries []string
	parts      int

	// The start of the first text parts, for the preview. Not of a message in a message.
	plain, html *captured
}

type captured struct {
	part *Part
	raw  []byte
}

func (p *parser) next() bool {
	if p.err != nil {
		return false
	}
	p.atStart = p.offset == 0 || p.ended
	line, err := p.r.ReadSlice('\n')
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
		p.err = err
		if len(line) == 0 || !errors.Is(err, io.EOF) {
			p.textEnd = p.lastTextEnd
			return false
		}
	}
	p.line = line
	p.offset += int64(len(line))
	p.textEnd = p.lastTextEnd
	p.ended = bytes.HasSuffix(line, []byte("\n"))
	end := len(line)
	if p.ended {
		p.lines++
		end--
		if end > 0 && line[end-1] == '\r' {
			end--
		}
	}
	p.lastTextEnd = p.offset - int64(len(line)-end)
	return true
}

// delimiter tells whether the last line is a boundary of this part or one around it.
func (p *parser) delimiter() (delimiter, bool) {
	if len(p.boundaries) == 0 || !p.atStart || !bytes.HasPrefix(p.line, []byte("--")) {
		return delimiter{}, false
	}
	for level := len(p.boundaries) - 1; level >= 0; level-- {
		rest, ok := bytes.CutPrefix(p.line[2:], []byte(p.boundaries[level]))
		if !ok {
			continue
		}
		closing := bytes.HasPrefix(rest, []byte("--"))
		if closing || len(bytes.TrimSpace(rest)) == 0 {
			lines := p.lines - 1 // the one before the boundary
			if p.ended {
				lines--
			}
			return delimiter{level: level, closing: closing, before: p.textEnd, lines: lines}, true
		}
	}
	return delimiter{}, false
}

func (p *parser) end() delimiter {
	return delimiter{level: -1, closing: true, before: p.offset, lines: p.lines}
}

// skip reads up to the next boundary.
func (p *parser) skip() delimiter {
	for p.next() {
		if d, ok := p.delimiter(); ok {
			return d
		}
	}
	return p.end()
}

// header reads a header and the empty line below it. A line that is no field is skipped. A
// boundary in it ends the part, and done tells so.
func (p *parser) header() (h Header, d delimiter, done bool) {
	start := p.offset
	for p.next() {
		if d, ok := p.delimiter(); ok {
			return h, d, true
		}
		if p.atStart && len(bytes.TrimRight(p.line, "\r\n")) == 0 {
			return h, delimiter{}, false
		}
		if p.offset-start > maxHeader {
			continue
		}
		if !p.atStart || p.line[0] == ' ' || p.line[0] == '\t' {
			if len(h) > 0 {
				last := &h[len(h)-1]
				last.Raw = append(last.Raw, p.line...)
			}
			continue
		}
		name, _, found := bytes.Cut(p.line, []byte(":"))
		name = bytes.TrimRight(name, " \t")
		if !found || len(name) == 0 || bytes.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			continue
		}
		h = append(h, Field{Name: string(name), Raw: bytes.Clone(p.line)})
	}
	return h, p.end(), true
}

// ParseHeader reads a header as Parse does: a line that is no field is skipped.
func ParseHeader(r io.Reader) (Header, error) {
	p := &parser{r: bufio.NewReaderSize(r, 4<<10), atStart: true}
	h, _, _ := p.header()
	if p.err != nil && !errors.Is(p.err, io.EOF) {
		return nil, p.err
	}
	return h, nil
}

// message reads a message: the outer one, or one in a part.
func (p *parser) message(depth int) (*Content, delimiter) {
	c := &Content{}
	start := p.offset
	h, d, done := p.header()
	c.readHeader(h)
	c.NoFields = len(h) == 0
	// The text of a message in a message is not the start of the outer one.
	plain, html := p.plain, p.html
	p.plain, p.html = nil, nil
	c.Body, d = p.part(h, start, d, done, depth, "text/plain")
	c.Preview = preview(p.plain, p.html)
	p.plain, p.html = plain, html
	return c, d
}

// part reads the body that goes with a header that was read. fallback is the type of a part
// that does not say what it is.
func (p *parser) part(h Header, start int64, d delimiter, done bool, depth int, fallback string) (*Part, delimiter) {
	p.parts++
	part := &Part{Header: start, Start: p.offset}
	part.readHeader(h, fallback)
	if done {
		// It ends in its header, so it has no body.
		part.Start = max(start, d.before)
		part.End = part.Start
		return part, d
	}
	boundary := part.Params["boundary"]
	encoded := part.Encoding == "base64" || part.Encoding == "quoted-printable"
	switch {
	case part.Multipart() && boundary != "" && depth < maxDepth:
		level := len(p.boundaries)
		p.boundaries = append(p.boundaries, boundary)
		inner := "text/plain"
		if part.Type == "multipart/digest" {
			inner = "message/rfc822"
		}
		d = p.skip()
		for d.level == level && !d.closing && p.parts < maxParts {
			childStart := p.offset
			h, ended, done := p.header()
			var child *Part
			child, d = p.part(h, childStart, ended, done, depth+1, inner)
			part.Parts = append(part.Parts, child)
		}
		p.boundaries = p.boundaries[:level]
		if d.level == level {
			d = p.skip()
		}
		part.End = max(part.Start, d.before)
		part.Size = part.End - part.Start
	case (part.Type == "message/rfc822" || part.Type == "message/global") && !encoded && depth < maxDepth:
		lines := p.lines
		part.Message, d = p.message(depth + 1)
		part.End = max(part.Start, d.before)
		part.Size = part.End - part.Start
		part.Lines = max(0, d.lines-lines)
	default:
		if part.Multipart() {
			// Without a boundary, or too deep: there is nothing to take apart.
			part.Type, part.Params = "text/plain", nil
		}
		d = p.leaf(part)
	}
	return part, d
}

// leaf reads the body of a part without parts.
func (p *parser) leaf(part *Part) delimiter {
	var text *captured
	if part.Disposition != "attachment" {
		if part.Type == "text/plain" && p.plain == nil {
			p.plain = &captured{part: part}
			text = p.plain
		} else if part.Type == "text/html" && p.html == nil {
			p.html = &captured{part: part}
			text = p.html
		}
	}
	d, found, lines := delimiter{}, false, p.lines
	var characters, size int64
	lineBreak := int64(0)
	for p.next() {
		if d, found = p.delimiter(); found {
			break
		}
		switch part.Encoding {
		case "base64":
			characters += int64(len(bytes.TrimRight(p.line, "\r\n\t =")))
		case "quoted-printable":
			// The line break is only of the body when another line follows.
			n, hard := quotedPrintableSize(p.line)
			size += lineBreak + n
			lineBreak = hard
		}
		if text != nil && len(text.raw) < maxCaptured {
			text.raw = append(text.raw, p.line...)
		}
	}
	if !found {
		d = p.end()
		size += lineBreak
	}
	part.End, part.Lines = max(part.Start, d.before), max(0, d.lines-lines)
	switch part.Encoding {
	case "base64":
		size = characters * 3 / 4
	case "quoted-printable":
	default:
		size = part.End - part.Start
	}
	part.Size = size
	return d
}

func (c *Content) readHeader(h Header) {
	c.MessageID = h.MessageIDs("Message-ID")
	c.InReplyTo = h.MessageIDs("In-Reply-To")
	c.References = h.MessageIDs("References")
	if f, ok := h.last("Subject"); ok {
		subject := DecodeWords(f.Value())
		c.Subject = &subject
	}
	if f, ok := h.last("Date"); ok {
		if at, ok := ParseDate(f.Value()); ok {
			c.SentAt = at.Format("2006-01-02T15:04:05Z07:00")
		}
	}
	for _, list := range []struct {
		name string
		to   *[]Address
	}{{"From", &c.From}, {"Sender", &c.Sender}, {"Reply-To", &c.ReplyTo}, {"To", &c.To}, {"Cc", &c.Cc}, {"Bcc", &c.Bcc}} {
		f, ok := h.last(list.name)
		if !ok {
			continue
		}
		groups := ParseGroups(f.Value())
		*list.to = allAddresses(groups)
		if slices.ContainsFunc(groups, func(g Group) bool { return g.Name != nil }) {
			if c.Groups == nil {
				c.Groups = map[string][]Group{}
			}
			c.Groups[strings.ToLower(list.name)] = groups
		}
	}
}

func (p *Part) readHeader(h Header, fallback string) {
	p.Type = fallback
	if f, ok := h.last("Content-Type"); ok {
		value, params := parseParams(f.Value())
		value = strings.ToLower(value)
		if main, sub, ok := strings.Cut(value, "/"); ok && isToken(main) && isToken(sub) {
			p.Type, p.Params = value, params
		} else {
			p.Type = "text/plain"
		}
	}
	if f, ok := h.last("Content-Disposition"); ok {
		value, params := parseParams(f.Value())
		p.Disposition, p.DispositionParams = strings.ToLower(value), params
		if p.Disposition != "inline" && p.Disposition != "" {
			// RFC 2183: what is not known is an attachment.
			p.Disposition = "attachment"
		}
	}
	if f, ok := h.last("Content-Transfer-Encoding"); ok {
		value, _ := parseParams(f.Value())
		p.Encoding = strings.ToLower(value)
	}
	if ids := h.MessageIDs("Content-ID"); len(ids) > 0 {
		p.ID = ids[0]
	}
	if f, ok := h.last("Content-Description"); ok {
		p.Description = DecodeWords(f.Value())
	}
	if f, ok := h.last("Content-Location"); ok {
		p.Location = strings.Join(strings.Fields(f.Value()), "")
	}
	if f, ok := h.last("Content-MD5"); ok {
		p.MD5 = f.Value()
	}
	if f, ok := h.last("Content-Language"); ok {
		for language := range strings.SplitSeq(f.Value(), ",") {
			if language = strings.TrimSpace(language); language != "" {
				p.Language = append(p.Language, language)
			}
		}
	}
}

// last gives the last field with a name: what JMAP says to use when there are more.
func (h Header) last(name string) (Field, bool) {
	for i := len(h) - 1; i >= 0; i-- {
		if strings.EqualFold(h[i].Name, name) {
			return h[i], true
		}
	}
	return Field{}, false
}

// MessageIDs gives the IDs in the last field with a name, without < and >.
func (h Header) MessageIDs(name string) []string {
	f, ok := h.last(name)
	if !ok {
		return nil
	}
	return ParseMessageIDs(f.Value())
}
