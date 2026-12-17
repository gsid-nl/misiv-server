// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package sieve reads and runs Sieve scripts (RFC 5228), with the extensions that mail clients
// and other servers use: the rules that people set for their own mail.
package sieve

import (
	"fmt"
	"strconv"
	"strings"
)

// MaxSize is how large a script is at most.
const MaxSize = 1 << 20

// Error is a mistake in a script, with where it is.
type Error struct {
	Line int
	Text string
}

func (e *Error) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Text) }

func errorAt(line int, format string, args ...any) *Error {
	return &Error{Line: line, Text: fmt.Sprintf(format, args...)}
}

// Command is a command, with the test of an if or elsif, and a block.
type Command struct {
	Name  string
	Line  int
	Args  []Arg
	Tests []*Test
	// Block is nil for a command that ends with a semicolon.
	Block []*Command
	// read is what Check made of Args.
	read *read
}

// Test is a test, with the tests of allof, anyof and not.
type Test struct {
	Name  string
	Line  int
	Args  []Arg
	Tests []*Test
	read  *read
}

// Arg is a tag, a number or a list of strings.
type Arg struct {
	Line    int
	Tag     string // without the colon
	Number  uint64
	Strings []string
	// IsNumber tells a number from a tag or strings; Strings is not nil for strings.
	IsNumber bool
}

func (a Arg) kind() string {
	switch {
	case a.Tag != "":
		return "the tag :" + a.Tag
	case a.IsNumber:
		return "a number"
	case len(a.Strings) == 1:
		return "a string"
	}
	return "a list of strings"
}

type tokenKind int

const (
	tEnd tokenKind = iota
	tIdentifier
	tTag
	tNumber
	tString
	tPunct
)

type token struct {
	kind   tokenKind
	text   string
	number uint64
	line   int
}

type lexer struct {
	s    string
	at   int
	line int
}

func (l *lexer) skip() error {
	for l.at < len(l.s) {
		switch c := l.s[l.at]; {
		case c == '\n':
			l.line++
			l.at++
		case c == ' ' || c == '\t' || c == '\r':
			l.at++
		case c == '#':
			for l.at < len(l.s) && l.s[l.at] != '\n' {
				l.at++
			}
		case strings.HasPrefix(l.s[l.at:], "/*"):
			end := strings.Index(l.s[l.at+2:], "*/")
			if end < 0 {
				return errorAt(l.line, "a comment that does not end")
			}
			l.line += strings.Count(l.s[l.at:l.at+2+end], "\n")
			l.at += end + 4
		default:
			return nil
		}
	}
	return nil
}

func identifierStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func identifierChar(c byte) bool  { return identifierStart(c) || c >= '0' && c <= '9' }

func (l *lexer) next() (token, error) {
	if err := l.skip(); err != nil {
		return token{}, err
	}
	if l.at == len(l.s) {
		return token{kind: tEnd, line: l.line}, nil
	}
	start, line := l.at, l.line
	c := l.s[l.at]
	switch {
	case identifierStart(c):
		for l.at < len(l.s) && identifierChar(l.s[l.at]) {
			l.at++
		}
		word := l.s[start:l.at]
		if strings.EqualFold(word, "text") && l.at < len(l.s) && l.s[l.at] == ':' {
			l.at++
			text, err := l.multiLine()
			return token{kind: tString, text: text, line: line}, err
		}
		return token{kind: tIdentifier, text: strings.ToLower(word), line: line}, nil
	case c == ':':
		l.at++
		if l.at == len(l.s) || !identifierStart(l.s[l.at]) {
			return token{}, errorAt(line, "a colon without a tag")
		}
		for l.at < len(l.s) && identifierChar(l.s[l.at]) {
			l.at++
		}
		return token{kind: tTag, text: strings.ToLower(l.s[start+1 : l.at]), line: line}, nil
	case c >= '0' && c <= '9':
		for l.at < len(l.s) && l.s[l.at] >= '0' && l.s[l.at] <= '9' {
			l.at++
		}
		n, err := strconv.ParseUint(l.s[start:l.at], 10, 64)
		if err != nil {
			return token{}, errorAt(line, "the number %s is too large", l.s[start:l.at])
		}
		if l.at < len(l.s) {
			shift := map[byte]uint{'k': 10, 'K': 10, 'm': 20, 'M': 20, 'g': 30, 'G': 30}[l.s[l.at]]
			if shift > 0 {
				if n > (1<<63)>>shift {
					return token{}, errorAt(line, "the number %s is too large", l.s[start:l.at+1])
				}
				n <<= shift
				l.at++
			}
		}
		return token{kind: tNumber, number: n, line: line}, nil
	case c == '"':
		var b strings.Builder
		l.at++
		for {
			if l.at == len(l.s) {
				return token{}, errorAt(line, "a string that does not end")
			}
			c := l.s[l.at]
			switch {
			case c == '"':
				l.at++
				return token{kind: tString, text: crlf(b.String()), line: line}, nil
			case c == '\\' && l.at+1 < len(l.s):
				l.at++
				c = l.s[l.at]
			case c == '\n':
				l.line++
			}
			b.WriteByte(c)
			l.at++
		}
	case strings.IndexByte("[](){},;", c) >= 0:
		l.at++
		return token{kind: tPunct, text: string(c), line: line}, nil
	}
	return token{}, errorAt(line, "unexpected %q", string(c))
}

// multiLine reads a string after text:, up to the line with only a dot.
func (l *lexer) multiLine() (string, error) {
	line := l.line
	for l.at < len(l.s) && (l.s[l.at] == ' ' || l.s[l.at] == '\t') {
		l.at++
	}
	if l.at < len(l.s) && l.s[l.at] == '#' {
		for l.at < len(l.s) && l.s[l.at] != '\n' {
			l.at++
		}
	}
	if l.at < len(l.s) && l.s[l.at] == '\r' {
		l.at++
	}
	if l.at == len(l.s) || l.s[l.at] != '\n' {
		return "", errorAt(line, "text: must end its line")
	}
	l.at++
	l.line++
	var b strings.Builder
	for {
		if l.at == len(l.s) {
			return "", errorAt(line, "a text: that does not end with a line with only a dot")
		}
		end := strings.IndexByte(l.s[l.at:], '\n')
		if end < 0 {
			end = len(l.s) - l.at
		}
		text := strings.TrimSuffix(l.s[l.at:l.at+end], "\r")
		l.at = min(len(l.s), l.at+end+1)
		l.line++
		if text == "." {
			return b.String(), nil
		}
		// A line that starts with a dot has it doubled.
		b.WriteString(strings.TrimPrefix(text, "."))
		b.WriteString("\r\n")
	}
}

// crlf makes every line end CRLF.
func crlf(s string) string {
	if !strings.Contains(s, "\n") {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

type parser struct {
	lexer
	tok token
}

func (p *parser) advance() error {
	var err error
	p.tok, err = p.next()
	return err
}

func (p *parser) punct(c string) bool { return p.tok.kind == tPunct && p.tok.text == c }

// parse reads the commands of a script, without checking what they are.
func parse(text string) ([]*Command, error) {
	if len(text) > MaxSize {
		return nil, errorAt(1, "the script is larger than %d bytes", MaxSize)
	}
	p := &parser{lexer: lexer{s: text, line: 1}}
	if err := p.advance(); err != nil {
		return nil, err
	}
	commands, err := p.commands(0)
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tEnd {
		return nil, errorAt(p.tok.line, "unexpected %s", p.describe())
	}
	return commands, nil
}

// maxNesting is how deep blocks and tests go at most.
const maxNesting = 64

func (p *parser) describe() string {
	switch p.tok.kind {
	case tEnd:
		return "end of the script"
	case tIdentifier:
		return p.tok.text
	case tTag:
		return ":" + p.tok.text
	case tNumber:
		return "a number"
	case tString:
		return "a string"
	}
	return strconv.Quote(p.tok.text)
}

func (p *parser) commands(depth int) ([]*Command, error) {
	var list []*Command
	for p.tok.kind == tIdentifier {
		c, err := p.command(depth)
		if err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, nil
}

func (p *parser) command(depth int) (*Command, error) {
	if depth > maxNesting {
		return nil, errorAt(p.tok.line, "blocks nested too deep")
	}
	c := &Command{Name: p.tok.text, Line: p.tok.line}
	if err := p.advance(); err != nil {
		return nil, err
	}
	var err error
	if c.Args, err = p.arguments(); err != nil {
		return nil, err
	}
	if c.Tests, err = p.tests(depth); err != nil {
		return nil, err
	}
	switch {
	case p.punct(";"):
		return c, p.advance()
	case p.punct("{"):
		if err := p.advance(); err != nil {
			return nil, err
		}
		if c.Block, err = p.commands(depth + 1); err != nil {
			return nil, err
		}
		if !p.punct("}") {
			return nil, errorAt(p.tok.line, "expected } or a command, not %s", p.describe())
		}
		if c.Block == nil {
			c.Block = []*Command{}
		}
		return c, p.advance()
	}
	return nil, errorAt(p.tok.line, "expected ; or { after %s, not %s", c.Name, p.describe())
}

func (p *parser) arguments() ([]Arg, error) {
	var args []Arg
	for {
		a := Arg{Line: p.tok.line}
		switch {
		case p.tok.kind == tTag:
			a.Tag = p.tok.text
		case p.tok.kind == tNumber:
			a.Number, a.IsNumber = p.tok.number, true
		case p.tok.kind == tString:
			a.Strings = []string{p.tok.text}
		case p.punct("["):
			if err := p.advance(); err != nil {
				return nil, err
			}
			a.Strings = []string{}
			for {
				if p.tok.kind != tString {
					return nil, errorAt(p.tok.line, "expected a string in the list, not %s", p.describe())
				}
				a.Strings = append(a.Strings, p.tok.text)
				if err := p.advance(); err != nil {
					return nil, err
				}
				if p.punct("]") {
					break
				}
				if !p.punct(",") {
					return nil, errorAt(p.tok.line, "expected , or ] in the list, not %s", p.describe())
				}
				if err := p.advance(); err != nil {
					return nil, err
				}
			}
		default:
			return args, nil
		}
		args = append(args, a)
		if err := p.advance(); err != nil {
			return nil, err
		}
	}
}

// tests reads a test or a list of tests in brackets, or nothing.
func (p *parser) tests(depth int) ([]*Test, error) {
	if depth > maxNesting {
		return nil, errorAt(p.tok.line, "tests nested too deep")
	}
	if p.tok.kind == tIdentifier {
		t, err := p.test(depth)
		if err != nil {
			return nil, err
		}
		return []*Test{t}, nil
	}
	if !p.punct("(") {
		return nil, nil
	}
	if err := p.advance(); err != nil {
		return nil, err
	}
	var list []*Test
	for {
		if p.tok.kind != tIdentifier {
			return nil, errorAt(p.tok.line, "expected a test, not %s", p.describe())
		}
		t, err := p.test(depth)
		if err != nil {
			return nil, err
		}
		list = append(list, t)
		if p.punct(")") {
			return list, p.advance()
		}
		if !p.punct(",") {
			return nil, errorAt(p.tok.line, "expected , or ) after a test, not %s", p.describe())
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
	}
}

func (p *parser) test(depth int) (*Test, error) {
	t := &Test{Name: p.tok.text, Line: p.tok.line}
	if err := p.advance(); err != nil {
		return nil, err
	}
	var err error
	if t.Args, err = p.arguments(); err != nil {
		return nil, err
	}
	if p.tok.kind == tIdentifier {
		var inner *Test
		if inner, err = p.test(depth + 1); err != nil {
			return nil, err
		}
		t.Tests = []*Test{inner}
		return t, nil
	}
	if p.punct("(") {
		t.Tests, err = p.tests(depth + 1)
		if t.Tests == nil && err == nil {
			t.Tests = []*Test{}
		}
	}
	return t, err
}
