// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// simpleItems are what FETCH can ask without more to say about it.
var simpleItems = map[string]item{
	"FLAGS": {write: func(m *fetched) error {
		m.out = appendFlags(m.out, &m.MailboxMessage)
		return nil
	}},
	"UID": {write: func(m *fetched) error {
		m.out = strconv.AppendUint(append(m.out, "UID "...), uint64(m.UID), 10)
		return nil
	}},
	"MODSEQ": {write: func(m *fetched) error {
		m.out = fmt.Appendf(m.out, "MODSEQ (%d)", m.ModSeq)
		return nil
	}},
	"INTERNALDATE": {detail: store.WithMessage, write: func(m *fetched) error {
		m.out = append(m.out, "INTERNALDATE "...)
		m.out = m.ReceivedAt.UTC().AppendFormat(m.out, `"_2-Jan-2006 15:04:05 -0700"`)
		return nil
	}},
	"RFC822.SIZE": {detail: store.WithMessage, write: func(m *fetched) error {
		m.out = fmt.Appendf(m.out, "RFC822.SIZE %d", m.Blob.Size)
		return nil
	}},
	"EMAILID": {detail: store.WithMessage, write: func(m *fetched) error {
		m.out = fmt.Appendf(m.out, "EMAILID (%s)", emailID(m.ID))
		return nil
	}},
	"THREADID": {detail: store.WithMessage, write: func(m *fetched) error {
		m.out = fmt.Appendf(m.out, "THREADID (%s)", threadID(m.Thread))
		return nil
	}},
	"PREVIEW": {detail: store.WithContent, write: func(m *fetched) error {
		m.out = m.quote(append(m.out, "PREVIEW "...), firstCharacters(m.parts.Preview, 200))
		return nil
	}},
	"ENVELOPE": {detail: store.WithContent, write: func(m *fetched) error {
		m.out = m.envelope(append(m.out, "ENVELOPE "...), m.parts)
		return nil
	}},
	"BODY": {detail: store.WithContent, write: func(m *fetched) error {
		m.out = m.structure(append(m.out, "BODY "...), m.parts.Body, false)
		return nil
	}},
	"BODYSTRUCTURE": {detail: store.WithContent, write: func(m *fetched) error {
		m.out = m.structure(append(m.out, "BODYSTRUCTURE "...), m.parts.Body, true)
		return nil
	}},
}

func simpleItem(name string) item {
	i := simpleItems[name]
	i.name = name
	return i
}

func firstCharacters(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// items reads what FETCH asks: one thing, or a list of them.
func (p *parser) items() []item {
	var list []item
	if p.peek('(') {
		p.list(func() { list = append(list, p.item()...) })
	} else {
		list = p.item()
	}
	if len(list) == 0 {
		p.fail("FETCH what?")
	}
	return list
}

func isItem(c byte) bool { return isDigit(c) || c == '.' || c|0x20 >= 'a' && c|0x20 <= 'z' }

func (p *parser) item() []item {
	name := strings.ToUpper(p.word("what to FETCH", isItem))
	simple := func(names ...string) []item {
		list := make([]item, len(names))
		for i, name := range names {
			list[i] = simpleItem(name)
		}
		return list
	}
	whole, header, text := &section{}, &section{what: "HEADER"}, &section{what: "TEXT"}
	switch name {
	case "FAST":
		return simple("FLAGS", "INTERNALDATE", "RFC822.SIZE")
	case "ALL":
		return simple("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")
	case "FULL":
		return simple("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY")
	case "RFC822":
		return []item{sectionItem(name, whole, nil, true)}
	case "RFC822.HEADER":
		return []item{sectionItem(name, header, nil, false)}
	case "RFC822.TEXT":
		return []item{sectionItem(name, text, nil, true)}
	case "PREVIEW":
		if len(p.rest) >= 7 && strings.EqualFold(p.rest[:7], " (LAZY)") {
			// A preview is there already, so it is never too much work.
			p.rest = p.rest[7:]
		}
	case "BODY", "BODY.PEEK":
		if name == "BODY" && !p.peek('[') {
			break
		}
		s := p.section()
		return []item{sectionItem("BODY["+s.name(p.c)+"]", s, p.partial(), name == "BODY")}
	case "BINARY", "BINARY.PEEK", "BINARY.SIZE":
		s := p.section()
		if s.what != "" {
			p.fail("BINARY is for a part, such as BINARY[1]")
		}
		i := item{detail: store.WithMessage, file: true}
		if len(s.path) > 0 {
			i.detail = store.WithContent
		}
		i.check = func(m *fetched) error {
			if _, encoding, _ := m.content(s.path); !decodes(encoding) {
				return no("UNKNOWN-CTE", "This server cannot decode a part")
			}
			return nil
		}
		if name == "BINARY.SIZE" {
			i.name = "BINARY.SIZE[" + s.name(p.c) + "]"
			i.write = func(m *fetched) error {
				m.out = append(m.out, i.name...)
				return m.binarySize(s.path)
			}
			return []item{i}
		}
		i.name, i.sees = "BINARY["+s.name(p.c)+"]", name == "BINARY"
		part := p.partial()
		i.write = func(m *fetched) error {
			m.out = append(m.out, i.name...)
			return m.binary(s.path, part)
		}
		return []item{i}
	}
	if _, ok := simpleItems[name]; !ok {
		p.fail("FETCH does not know " + printable(name))
		return nil
	}
	return simple(name)
}

// decodes tells whether a Content-Transfer-Encoding is one to decode, or is none.
func decodes(encoding string) bool {
	switch encoding {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
		return true
	}
	return false
}

func sectionItem(name string, s *section, part *partial, sees bool) item {
	i := item{name: name, detail: store.WithMessage, file: true, sees: sees}
	if len(s.path) > 0 {
		i.detail = store.WithContent
	}
	i.write = func(m *fetched) error {
		m.out = append(m.out, name...)
		return m.body(s, part)
	}
	return i
}

// section reads a section in its brackets, such as [1.2.HEADER].
func (p *parser) section() *section {
	s := &section{}
	p.need('[')
	dot := false
	for p.err == nil && p.rest != "" && isDigit(p.rest[0]) {
		n := p.number()
		if n == 0 {
			p.fail("Parts are counted from 1")
		}
		s.path = append(s.path, n)
		if dot = p.take('.'); !dot {
			break
		}
	}
	if dot || len(s.path) == 0 && !p.peek(']') {
		s.what = strings.ToUpper(p.word("a section", func(c byte) bool { return isItem(c) && !isDigit(c) }))
		switch s.what {
		case "HEADER", "TEXT":
		case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
			p.space()
			p.list(func() { s.fields = append(s.fields, p.astring()) })
			if len(s.fields) == 0 {
				p.fail("Which fields of the header?")
			}
		default:
			if s.what != "MIME" || len(s.path) == 0 {
				p.fail("There is no section " + printable(s.what))
			}
		}
	}
	p.need(']')
	return s
}

// partial reads a piece of a section, such as <0.1024>, if it is there.
func (p *parser) partial() *partial {
	if !p.take('<') {
		return nil
	}
	part := &partial{start: int64(p.number64())}
	p.need('.')
	part.count = int64(p.number())
	p.need('>')
	if part.count == 0 {
		p.fail("A piece of nothing")
	}
	return part
}
