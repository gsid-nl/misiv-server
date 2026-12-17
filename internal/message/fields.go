// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"encoding/base64"
	"encoding/hex"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Address is a name and an address in a header. Name is empty when there is none.
type Address struct {
	Name  string `json:"n,omitempty"`
	Email string `json:"e"`
}

// Group is the addresses of a group such as "Friends: ada@example.com, grace@example.com;".
// Addresses outside a group are in one without a name.
type Group struct {
	Name      *string   `json:"n,omitempty"`
	Addresses []Address `json:"a,omitzero"`
}

// ParseAddresses reads the addresses of a field, also those in groups.
func ParseAddresses(value string) []Address { return allAddresses(ParseGroups(value)) }

func allAddresses(groups []Group) []Address {
	list := []Address{}
	for _, group := range groups {
		list = append(list, group.Addresses...)
	}
	return list
}

// ParseGroups reads a field with addresses. Programs write these in many wrong ways, so it
// takes everything: a name that should have quotes, an address without a domain.
func ParseGroups(value string) []Group {
	var groups []Group
	current := Group{}
	inGroup := false
	finish := func() {
		if inGroup || len(current.Addresses) > 0 {
			if current.Addresses == nil {
				current.Addresses = []Address{}
			}
			groups = append(groups, current)
		}
		current, inGroup = Group{}, false
	}

	var name, comment strings.Builder
	angle, hasAngle := "", false
	add := func() {
		text := strings.TrimSpace(name.String())
		note := strings.TrimSpace(comment.String())
		a := Address{}
		switch {
		case hasAngle:
			a = Address{Name: DecodeWords(text), Email: angle}
			if a.Name == "" {
				a.Name = DecodeWords(note)
			}
		case text != "":
			a = Address{Name: DecodeWords(note), Email: text}
			if strings.Contains(text, "@") {
				a.Email = strings.Join(strings.Fields(text), "")
			}
		}
		a.Email = cleanText(decodeUnknown([]byte(a.Email)))
		if a != (Address{}) {
			current.Addresses = append(current.Addresses, a)
		}
		name.Reset()
		comment.Reset()
		angle, hasAngle = "", false
	}

	for i := 0; i < len(value); i++ {
		switch c := value[i]; c {
		case '"':
			// Without its end it is an ordinary character.
			text, n, ok := quoted(value[i:])
			if !ok {
				name.WriteByte(c)
				continue
			}
			name.WriteString(text)
			i += n - 1
		case '(':
			text, n := inBrackets(value[i:])
			if comment.Len() > 0 {
				comment.WriteByte(' ')
			}
			comment.WriteString(text)
			i += n - 1
		case '<':
			var n int
			angle, n = inAngles(value[i:])
			hasAngle = true
			// A route before the address: <@relay.example:ada@example.com>.
			if strings.HasPrefix(angle, "@") {
				if _, address, ok := strings.Cut(angle, ":"); ok {
					angle = address
				}
			}
			i += n - 1
		case ',':
			add()
		case ';':
			add()
			finish()
		case ':':
			if inGroup || hasAngle || strings.Contains(name.String(), "@") {
				name.WriteByte(c)
				continue
			}
			label := DecodeWords(strings.TrimSpace(name.String()))
			name.Reset()
			comment.Reset()
			finish()
			current.Name, inGroup = &label, true
		default:
			name.WriteByte(c)
		}
	}
	add()
	finish()
	return groups
}

// inAngles reads an address between < and > at the start of s, and gives it without spaces and
// comments, and its length.
func inAngles(s string) (text string, length int) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; c {
		case '>':
			return b.String(), i + 1
		case '"':
			_, n, ok := quoted(s[i:])
			if !ok {
				n = 1
			}
			b.WriteString(s[i : i+n])
			i += n - 1
		case '(':
			_, n := inBrackets(s[i:])
			i += n - 1
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), len(s)
}

// quoted reads a quoted string at the start of s, and gives what is in it and its length.
func quoted(s string) (text string, length int, ok bool) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '"':
			return b.String(), i + 1, true
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, false
}

// inBrackets reads a comment at the start of s, which can have comments in it.
func inBrackets(s string) (text string, length int) {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case c == '(':
			if depth > 0 {
				b.WriteByte(c)
			}
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return b.String(), i + 1
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), len(s)
}

// ParseMessageIDs reads the IDs of a field such as References, without < and >.
func ParseMessageIDs(value string) []string {
	ids := []string{}
	rest := value
	for {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start:], '>')
		if end < 0 {
			break
		}
		if id := strings.Join(strings.Fields(rest[start+1:start+end]), ""); id != "" {
			ids = append(ids, id)
		}
		rest = rest[start+end+1:]
	}
	if len(ids) == 0 {
		// Some programs leave the brackets out.
		ids = append(ids, strings.Fields(strings.Trim(value, "<> \t"))...)
	}
	return ids
}

// ParseDate reads a Date field.
func ParseDate(value string) (time.Time, bool) {
	at, err := mail.ParseDate(value)
	if err != nil {
		var b strings.Builder
		for i := 0; i < len(value); i++ {
			if value[i] == '(' {
				_, n := inBrackets(value[i:])
				i += n - 1
				continue
			}
			b.WriteByte(value[i])
		}
		value = strings.Join(strings.Fields(b.String()), " ")
		// The forms that old programs and scripts write.
		for _, layout := range []string{
			"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05",
			"2 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05", "Mon Jan 2 15:04:05 2006", "Mon Jan 2 15:04:05 MST 2006",
			"Mon, 2 Jan 2006 15:04 -0700", time.RFC3339, "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05",
		} {
			if at, err = time.Parse(layout, value); err == nil {
				break
			}
		}
	}
	if err != nil || at.Year() < 1 || at.Year() > 9999 {
		return time.Time{}, false
	}
	return at, true
}

var encodedWord = regexp.MustCompile(`=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=`)

// DecodeWords decodes the encoded words (RFC 2047) in a value, such as =?utf-8?q?caf=C3=A9?=.
func DecodeWords(value string) string {
	matches := encodedWord.FindAllStringSubmatchIndex(value, -1)
	if matches == nil {
		return cleanText(decodeUnknown([]byte(value)))
	}
	var out strings.Builder
	// Programs cut a text in words at any byte, also halfway a character. So the words next
	// to each other are put together before their characters are read.
	var pending []byte
	charset := ""
	flush := func() {
		if len(pending) > 0 {
			text, _ := DecodeText(pending, charset)
			out.WriteString(text)
			pending = pending[:0]
		}
	}
	last := 0
	for i, m := range matches {
		between := value[last:m[0]]
		// Space between two encoded words is not of the text.
		if i == 0 || strings.TrimSpace(between) != "" {
			flush()
			out.WriteString(decodeUnknown([]byte(between)))
		}
		name, _, _ := strings.Cut(strings.ToLower(value[m[2]:m[3]]), "*") // a language can follow
		if name != charset {
			flush()
			charset = name
		}
		text := value[m[6]:m[7]]
		if strings.EqualFold(value[m[4]:m[5]], "b") {
			pending = append(pending, decodeBase64(text)...)
		} else {
			pending = append(pending, decodeQ(text)...)
		}
		last = m[1]
	}
	flush()
	out.WriteString(decodeUnknown([]byte(value[last:])))
	return cleanText(out.String())
}

// cleanText takes out what would break the lines of a program that shows a header.
func cleanText(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func decodeBase64(s string) []byte {
	s = strings.Map(func(r rune) rune {
		if isBase64(byte(r)) && r < 128 {
			return r
		}
		return -1
	}, s)
	b, _ := base64.RawStdEncoding.DecodeString(s[:len(s)-len(s)%4])
	if rest, err := base64.RawStdEncoding.DecodeString(s[len(s)-len(s)%4:]); err == nil {
		b = append(b, rest...)
	}
	return b
}

func decodeQ(s string) []byte {
	var b []byte
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '_':
			b = append(b, ' ')
		case s[i] == '=' && i+2 < len(s):
			if c, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b = append(b, c[0])
				i += 2
			} else {
				b = append(b, s[i])
			}
		default:
			b = append(b, s[i])
		}
	}
	return b
}

func isToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`()<>@,;:\"/[]?=`, r) })
}

// parseParams reads a value with parameters, such as: attachment; filename="a b.pdf". The
// names are in lower case. It reads the forms of RFC 2231 (filename*0*=utf-8”a%20b), and
// what programs write instead of those: encoded words, names without quotes.
func parseParams(value string) (string, map[string]string) {
	first, rest := cutParam(value)
	main := strings.TrimSpace(stripComments(first))
	params := map[string]string{}
	type piece struct {
		number  int
		encoded bool
		value   string
	}
	pieces := map[string][]piece{}
	for rest != "" {
		var param string
		param, rest = cutParam(rest)
		name, v, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		name, v = strings.ToLower(strings.TrimSpace(stripComments(name))), strings.TrimSpace(v)
		isQuoted := false
		if strings.HasPrefix(v, `"`) {
			if text, _, ok := quoted(v); ok {
				v, isQuoted = text, true
			} else {
				v = strings.Trim(v, `"`)
			}
		} else {
			v = strings.TrimSpace(stripComments(v))
		}
		name, encoded := strings.CutSuffix(name, "*")
		base, number, isPiece := strings.Cut(name, "*")
		if n, err := strconv.Atoi(number); isPiece && err == nil && n >= 0 {
			pieces[base] = append(pieces[base], piece{n, encoded, v})
			continue
		}
		if encoded && !isQuoted || encoded && strings.Count(v, "'") >= 2 {
			pieces[name] = append(pieces[name], piece{0, true, v})
			continue
		}
		if _, set := params[name]; !set && name != "" {
			params[name] = DecodeWords(v)
		}
	}
	for name, list := range pieces {
		slices.SortStableFunc(list, func(a, b piece) int { return a.number - b.number })
		charset := ""
		var raw []byte
		for i, p := range list {
			v := p.value
			if p.encoded {
				if i == 0 {
					if parts := strings.SplitN(v, "'", 3); len(parts) == 3 {
						charset, v = parts[0], parts[2]
					}
				}
				raw = append(raw, decodePercent(v)...)
			} else {
				raw = append(raw, v...)
			}
		}
		text, _ := DecodeText(raw, charset)
		params[name] = cleanText(text)
	}
	if len(params) == 0 {
		params = nil
	}
	return main, params
}

// cutParam cuts s at the first semicolon that is not in quotes.
func cutParam(s string) (string, string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			if _, n, ok := quoted(s[i:]); ok {
				i += n - 1
			}
		case ';':
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

func stripComments(s string) string {
	if !strings.Contains(s, "(") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '(' {
			_, n := inBrackets(s[i:])
			i += n - 1
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func decodePercent(s string) []byte {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b = append(b, c[0])
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return b
}

// The prefixes that programs put before a subject when someone answers or forwards, in the
// languages of most of the mail here.
var subjectPrefix = regexp.MustCompile(`(?i)^\s*(re|r|fwd?|fw|antw|betr|doorst|aw|wg|sv|vs|vb|tr|rif|i|rv|res|enc|odp|pd|ynt|ilt)\s*(\[\d+\]|\(\d+\)|\^\d+)?\s*:`)
var subjectTag = regexp.MustCompile(`^\s*\[[^\[\]]*\]`)

// BaseSubject gives the subject without what answering, forwarding and mailing lists add to
// it, and without spaces and capitals. Messages in one conversation have the same one.
func BaseSubject(subject string) string {
	for {
		short := subjectPrefix.ReplaceAllString(subject, "")
		if rest := subjectTag.ReplaceAllString(short, ""); strings.TrimSpace(rest) != "" {
			short = rest
		}
		if trimmed, ok := strings.CutSuffix(strings.TrimSpace(short), "(fwd)"); ok {
			short = trimmed
		}
		if short == subject {
			return strings.ToLower(strings.Join(strings.Fields(subject), ""))
		}
		subject = short
	}
}

// ParseParams reads a value with parameters, such as that of Content-Type: what comes before
// them, and the parameters by their names in lower case.
func ParseParams(value string) (string, map[string]string) { return parseParams(value) }
