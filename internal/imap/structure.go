// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"maps"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// header writes a text of the header: encoded for a client that does not read UTF-8 there.
func (c *conn) header(out []byte, s string) []byte {
	if !c.utf8 && !isASCII(s) {
		s = mime.QEncoding.Encode("utf-8", s)
	}
	return c.quote(out, s)
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// addresses writes a field with addresses. A group has its name before its addresses, and an
// end after them.
func (c *conn) addresses(out []byte, groups []message.Group) []byte {
	from := len(out)
	out = append(out, '(')
	for _, g := range groups {
		if g.Name != nil {
			out = append(c.header(append(out, "(NIL NIL "...), *g.Name), " NIL)"...)
		}
		out = c.addressList(out, g.Addresses)
		if g.Name != nil {
			out = append(out, "(NIL NIL NIL NIL)"...)
		}
	}
	if len(out) == from+1 {
		return append(out[:from], "NIL"...)
	}
	return append(out, ')')
}

func (c *conn) addressList(out []byte, list []message.Address) []byte {
	for _, a := range list {
		out = append(out, '(')
		if a.Name == "" {
			out = append(out, "NIL"...)
		} else {
			out = c.header(out, a.Name)
		}
		// The place after the name was for a route, which nobody uses.
		out = append(out, " NIL "...)
		local, domain := a.Email, ""
		if at := strings.LastIndexByte(a.Email, '@'); at >= 0 {
			local, domain = a.Email[:at], a.Email[at+1:]
		}
		// Not NIL, because that is the start or the end of a group.
		out = append(c.quote(out, local), ' ')
		out = append(c.quote(out, domain), ')')
	}
	return out
}

// envelope writes the header as IMAP sums it up.
func (c *conn) envelope(out []byte, m *message.Content) []byte {
	out = append(out, '(')
	if at, err := time.Parse(time.RFC3339, m.SentAt); err == nil {
		out = at.AppendFormat(out, `"Mon, 02 Jan 2006 15:04:05 -0700"`)
	} else {
		out = append(out, "NIL"...)
	}
	out = append(out, ' ')
	if m.Subject == nil {
		out = append(out, "NIL"...)
	} else {
		out = c.header(out, *m.Subject)
	}
	for _, field := range []struct {
		name string
		list []message.Address
	}{{"from", m.From}, {"sender", m.Sender}, {"reply-to", m.ReplyTo}, {"to", m.To}, {"cc", m.Cc}, {"bcc", m.Bcc}} {
		groups := m.Groups[field.name]
		if groups == nil && len(field.list) == 0 && (field.name == "sender" || field.name == "reply-to") {
			// Who sent it and who gets the answer is the author when it does not say so.
			field.list, groups = m.From, m.Groups["from"]
		}
		if groups == nil {
			groups = []message.Group{{Addresses: field.list}}
		}
		out = c.addresses(append(out, ' '), groups)
	}
	for _, ids := range [][]string{m.InReplyTo, m.MessageID} {
		text := ""
		if len(ids) > 0 {
			text = "<" + strings.Join(ids, "> <") + ">"
		}
		out = c.nquote(append(out, ' '), text)
	}
	return append(out, ')')
}

// params writes the parameters of a Content-Type or Content-Disposition.
func (c *conn) params(out []byte, params map[string]string) []byte {
	if len(params) == 0 {
		return append(out, "NIL"...)
	}
	out = append(out, '(')
	for i, name := range slices.Sorted(maps.Keys(params)) {
		value := params[name]
		if !c.utf8 && !isASCII(value) {
			name, value = name+"*", "utf-8''"+percent(value)
		}
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(c.quote(out, name), ' ')
		out = c.quote(out, value)
	}
	return append(out, ')')
}

// percent encodes a value as RFC 2231 does.
func percent(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'z' || strings.IndexByte("!#$&+-.^_`{}~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

const emptyText = `("text" "plain" NIL NIL NIL "7bit" 0 0)`

// structure writes what parts there are: BODY, or with extended BODYSTRUCTURE.
func (c *conn) structure(out []byte, p *message.Part, extended bool) []byte {
	out = append(out, '(')
	kind, sub, _ := strings.Cut(p.Type, "/")
	if p.Multipart() {
		for _, child := range p.Parts {
			out = c.structure(out, child, extended)
		}
		if len(p.Parts) == 0 {
			// There has to be one.
			out = append(out, emptyText...)
		}
		out = c.quote(append(out, ' '), sub)
		if extended {
			out = c.params(append(out, ' '), p.Params)
			out = c.extension(out, p)
		}
		return append(out, ')')
	}
	out = append(c.quote(out, kind), ' ')
	out = append(c.quote(out, sub), ' ')
	out = append(c.params(out, p.Params), ' ')
	id := p.ID
	if id != "" {
		id = "<" + id + ">"
	}
	out = append(c.nquote(out, id), ' ')
	if p.Description == "" {
		out = append(out, "NIL "...)
	} else {
		out = append(c.header(out, p.Description), ' ')
	}
	encoding := p.Encoding
	if encoding == "" {
		encoding = "7bit"
	}
	out = fmt.Appendf(c.quote(out, encoding), " %d", p.End-p.Start)
	switch {
	case p.Type == "message/rfc822" || p.Type == "message/global" && c.rev2:
		if m := p.Message; m != nil {
			out = append(c.envelope(append(out, ' '), m), ' ')
			out = c.structure(out, m.Body, extended)
		} else {
			// It is encoded, which it may not be. A client counts on something here.
			out = append(out, " (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) "+emptyText...)
		}
		out = fmt.Appendf(out, " %d", p.Lines)
	case kind == "text":
		out = fmt.Appendf(out, " %d", p.Lines)
	}
	if extended {
		out = c.nquote(append(out, ' '), p.MD5)
		out = c.extension(out, p)
	}
	return append(out, ')')
}

// extension writes the disposition, the languages and the location.
func (c *conn) extension(out []byte, p *message.Part) []byte {
	out = append(out, ' ')
	if p.Disposition == "" {
		out = append(out, "NIL"...)
	} else {
		out = append(c.quote(append(out, '('), p.Disposition), ' ')
		out = append(c.params(out, p.DispositionParams), ')')
	}
	out = append(out, ' ')
	if len(p.Language) == 0 {
		out = append(out, "NIL"...)
	} else {
		out = append(out, '(')
		for i, language := range p.Language {
			if i > 0 {
				out = append(out, ' ')
			}
			out = c.quote(out, language)
		}
		out = append(out, ')')
	}
	return c.nquote(append(out, ' '), p.Location)
}
