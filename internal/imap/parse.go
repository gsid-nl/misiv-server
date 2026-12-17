// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/uidset"
	"github.com/gsid-nl/misiv-server/internal/utf7"
)

// answer is how a command ends when it does not work: NO, or BAD for one that is wrong. As an
// error it can have a response code, such as NONEXISTENT.
type answer struct {
	bad        bool
	code, text string
}

func (a *answer) Error() string {
	word := "NO "
	if a.bad {
		word = "BAD "
	}
	if a.code != "" {
		word += "[" + a.code + "] "
	}
	return word + a.text
}

func no(code, text string) error { return &answer{code: code, text: text} }

func bad(text string) error { return &answer{bad: true, text: text} }

// maxLiterals is how many bytes the literals of one command have together, without a message.
const maxLiterals = 64 << 10

// parser reads a command. After the first error it reads nothing more: every method gives a
// zero value then, and end gives the error. So a command is read without looking for errors,
// except in a loop.
type parser struct {
	c *conn
	// rest is what is left of the line. A literal goes on in the line after it.
	rest     string
	literals int
	err      error
}

func (p *parser) fail(text string) {
	if p.err == nil {
		p.err = bad(text)
	}
}

// end tells what is wrong with the command, which must end here.
func (p *parser) end() error {
	if p.rest != "" {
		p.fail("There is more than expected: " + printable(p.rest))
	}
	return p.err
}

// printable makes text from the client fit for an answer.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// skip reads the literals that still come after a command that went wrong, because the client
// sent them without waiting.
func (p *parser) skip() error {
	for {
		n, waits, ok := announced(p.rest)
		if !ok || waits {
			return nil
		}
		if err := p.c.discard(n); err != nil {
			return err
		}
		var err error
		if p.rest, err = p.c.readLine(); err != nil {
			return err
		}
	}
}

// announced finds the literal that a line ends with: {12}, {12+} or ~{12}. waits tells
// whether the client waits for a go-ahead.
func announced(line string) (n int64, waits, ok bool) {
	open := strings.LastIndexByte(line, '{')
	if open < 0 || !strings.HasSuffix(line, "}") {
		return 0, false, false
	}
	digits, atOnce := strings.CutSuffix(line[open+1:len(line)-1], "+")
	n, err := strconv.ParseInt(digits, 10, 63)
	if err != nil || digits[0] == '+' || digits[0] == '-' {
		return 0, false, false
	}
	return n, !atOnce, true
}

// peek tells whether the next byte is c.
func (p *parser) peek(c byte) bool { return p.err == nil && p.rest != "" && p.rest[0] == c }

// take skips the next byte when it is c.
func (p *parser) take(c byte) bool {
	if !p.peek(c) {
		return false
	}
	p.rest = p.rest[1:]
	return true
}

func (p *parser) need(c byte) {
	if !p.take(c) {
		name := "\"" + string(c) + "\""
		if c == ' ' {
			name = "a space"
		}
		if p.rest == "" {
			p.fail("The command is not complete: " + name + " is missing")
		} else {
			p.fail("Expected " + name + " before: " + printable(p.rest))
		}
	}
}

func (p *parser) space() { p.need(' ') }

// word reads the characters for which ok is true, at least one.
func (p *parser) word(what string, ok func(c byte) bool) string {
	if p.err != nil {
		return ""
	}
	n := 0
	for n < len(p.rest) && ok(p.rest[n]) {
		n++
	}
	if n == 0 {
		p.fail("Expected " + what + " before: " + printable(p.rest))
		return ""
	}
	word := p.rest[:n]
	p.rest = p.rest[n:]
	return word
}

func isAtom(c byte) bool {
	return c > ' ' && c < 0x7f && strings.IndexByte(`(){%*"\]`, c) < 0
}

func isAstring(c byte) bool { return isAtom(c) || c == ']' }

func (p *parser) atom() string { return p.word("a word", isAtom) }

// keyword reads a word that the protocol knows, in capitals.
func (p *parser) keyword() string { return strings.ToUpper(p.atom()) }

// is skips a keyword when it is the next one, with nothing attached to it.
func (p *parser) is(keyword string) bool {
	n := len(keyword)
	if p.err != nil || len(p.rest) < n || !strings.EqualFold(p.rest[:n], keyword) || len(p.rest) > n && isAtom(p.rest[n]) {
		return false
	}
	p.rest = p.rest[n:]
	return true
}

func (p *parser) number() uint32 {
	n, err := strconv.ParseUint(p.word("a number", isDigit), 10, 32)
	if err != nil {
		p.fail("A number is too large")
	}
	return uint32(n)
}

func (p *parser) number64() uint64 {
	n, err := strconv.ParseUint(p.word("a number", isDigit), 10, 63)
	if err != nil {
		p.fail("A number is too large")
	}
	return n
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// quoted reads a string in quotes.
func (p *parser) quoted() string {
	p.need('"')
	if p.err != nil {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(p.rest); i++ {
		switch c := p.rest[i]; c {
		case '"':
			p.rest = p.rest[i+1:]
			if !utf8.ValidString(b.String()) {
				p.fail("A string is not in UTF-8")
			}
			return b.String()
		case '\\':
			if i++; i == len(p.rest) || p.rest[i] != '"' && p.rest[i] != '\\' {
				p.fail(`After a \ comes a " or a \`)
				return ""
			}
			b.WriteByte(p.rest[i])
		default:
			b.WriteByte(c)
		}
	}
	p.fail("A string has no end")
	return ""
}

// announce reads the start of a literal, which is the end of a line, and gives its size. The
// client sends it after accept.
func (p *parser) announce() (n int64, waits bool) {
	p.take('~')
	var ok bool
	if n, waits, ok = announced(p.rest); !ok || p.rest[0] != '{' || strings.IndexByte(p.rest, '}') != len(p.rest)-1 {
		p.fail("Expected a literal at: " + printable(p.rest))
	}
	return n, waits
}

// accept asks for a literal that was announced, when the client waits for that.
func (p *parser) accept(waits bool) {
	p.rest = ""
	if waits {
		p.c.out = append(p.c.out, "+ Go ahead\r\n"...)
	}
}

// literal reads a string of a given length.
func (p *parser) literal() string {
	n, waits := p.announce()
	if p.err != nil {
		return ""
	}
	if n > int64(maxLiterals-p.literals) {
		p.err = no("TOOBIG", "The command is too long")
		return ""
	}
	p.literals += int(n)
	p.accept(waits)
	text, err := p.c.readFull(int(n))
	if err == nil {
		p.rest, err = p.c.readLine()
	}
	if err != nil {
		p.err = err
		return ""
	}
	return text
}

// isString tells whether a string in quotes or a literal comes next.
func (p *parser) isString() bool {
	return p.peek('"') || p.peek('{') || p.peek('~') && strings.HasPrefix(p.rest, "~{")
}

func (p *parser) str() string {
	if p.peek('"') {
		return p.quoted()
	}
	return p.literal()
}

// astring reads a word, or any text as a string.
func (p *parser) astring() string {
	if p.isString() {
		return p.str()
	}
	return p.word("a word or a string", isAstring)
}

// nstring reads a string or NIL, which is empty.
func (p *parser) nstring() string {
	if p.is("NIL") {
		return ""
	}
	return p.str()
}

// mailbox reads the name of a mailbox.
func (p *parser) mailbox() string {
	name, ok := p.decodeName(p.astring())
	if !ok && p.err == nil {
		// A name that no mailbox can have, and some programs end the connection after BAD.
		p.err = no("CANNOT", "The name of the mailbox is not in modified UTF-7")
	}
	return name
}

// pattern reads a name with the wildcards of LIST.
func (p *parser) pattern() string {
	name := ""
	if p.isString() {
		name = p.str()
	} else {
		name = p.word("a pattern", func(c byte) bool { return isAstring(c) || c == '%' || c == '*' })
	}
	// What is no name fits none, and that is no mistake.
	decoded, _ := p.decodeName(name)
	return decoded
}

// decodeName reads modified UTF-7. What is not that, ok tells, it gives as it is.
func (p *parser) decodeName(name string) (decoded string, ok bool) {
	if p.c.utf8 {
		return name, true
	}
	decoded, ok = utf7.Decode(name)
	if !ok || !utf8.ValidString(decoded) {
		return name, false
	}
	return decoded, true
}

// list reads things between parentheses, with a space between them. It can be empty.
func (p *parser) list(read func()) {
	p.need('(')
	if p.take(')') {
		return
	}
	for p.err == nil {
		read()
		if p.take(')') {
			return
		}
		p.space()
	}
}

// numbers is a set of sequence numbers or UIDs as the client wrote it.
type numbers struct {
	// ranges are in any order; 0 is the *.
	ranges []uidset.Range
	// saved: it is $, the result of the last search.
	saved bool
}

func (p *parser) numbers() numbers {
	if p.take('$') {
		return numbers{saved: true}
	}
	var n numbers
	one := func() uint32 {
		if p.take('*') {
			return 0
		}
		i := p.number()
		if i == 0 {
			p.fail("Messages are counted from 1")
		}
		return i
	}
	for p.err == nil {
		r := uidset.Range{First: one()}
		if r.Last = r.First; p.take(':') {
			r.Last = one()
		}
		n.ranges = append(n.ranges, r)
		if !p.take(',') {
			break
		}
	}
	return n
}

// set gives the numbers, with last for a *.
func (n numbers) set(last uint32) uidset.Set {
	ranges := slices.Clone(n.ranges)
	for i := range ranges {
		r := &ranges[i]
		if r.First == 0 {
			r.First = last
		}
		if r.Last == 0 {
			r.Last = last
		}
		if r.First > r.Last {
			r.First, r.Last = r.Last, r.First
		}
	}
	return uidset.Of(ranges...)
}

// knownUIDs reads a set of UIDs without a *.
func (p *parser) knownUIDs() uidset.Set {
	n := p.numbers()
	for _, r := range n.ranges {
		if r.First == 0 || r.Last == 0 {
			n.saved = true
		}
	}
	if n.saved {
		p.fail("Only numbers can be here")
	}
	return n.set(math.MaxUint32)
}

// date reads a day, such as 1-Feb-2026.
func (p *parser) date() time.Time {
	quoted := p.take('"')
	text := p.word("a date", func(c byte) bool { return isDigit(c) || c == '-' || c|0x20 >= 'a' && c|0x20 <= 'z' })
	if quoted {
		p.need('"')
	}
	t, err := time.Parse("2-Jan-2006", text)
	if err != nil {
		p.fail("A date is as 1-Feb-2026")
	}
	return t
}

// dateTime reads a moment, such as "01-Feb-2026 10:20:30 +0100".
func (p *parser) dateTime() time.Time {
	text := p.quoted()
	t, err := time.Parse("_2-Jan-2006 15:04:05 -0700", text)
	if err != nil {
		p.fail(`A time is as "01-Feb-2026 10:20:30 +0100"`)
	}
	return t
}

// flags reads a list of flags: between parentheses, or in STORE also without.
func (p *parser) flags(bare bool) messageFlags {
	var f messageFlags
	if p.peek('(') {
		p.list(func() { p.flag(&f) })
		return f
	}
	if !bare {
		p.need('(')
	}
	for p.err == nil {
		if p.flag(&f); !p.take(' ') {
			break
		}
	}
	return f
}

func (p *parser) flag(f *messageFlags) {
	if !p.take('\\') {
		f.keywords = append(f.keywords, p.atom())
		return
	}
	name := p.atom()
	if p.err != nil {
		return
	}
	for _, known := range systemFlags {
		if strings.EqualFold(name, known.name) {
			f.flags |= known.flag
			return
		}
	}
	switch strings.ToUpper(name) {
	case "DELETED":
		f.deleted = true
	case "RECENT":
		// Nobody can set it, and old clients try.
	default:
		p.fail(fmt.Sprintf(`There is no flag \%s`, name))
	}
}
