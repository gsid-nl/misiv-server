// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/ianaindex"
)

// DecodeText turns bytes in a character set into text. ok is false when the character set is
// not known or the bytes are not of it; the text is then a guess.
func DecodeText(b []byte, charset string) (text string, ok bool) {
	charset = strings.ToLower(strings.Trim(charset, " \t\"'"))
	switch charset {
	case "", "us-ascii", "ascii", "utf-8", "utf8":
		// Many programs send other bytes than they say, and these are easy to tell.
		return decodeUnknown(b), utf8.Valid(b)
	}
	var e encoding.Encoding
	e, err := htmlindex.Get(charset)
	if err != nil {
		e, err = ianaindex.MIME.Encoding(charset)
	}
	if err != nil || e == nil {
		return decodeUnknown(b), false
	}
	decoded, err := e.NewDecoder().Bytes(b)
	if err != nil {
		return decodeUnknown(b), false
	}
	return string(decoded), !bytes.ContainsRune(decoded, utf8.RuneError)
}

// decodeUnknown reads bytes as UTF-8, and when they are not as the character set of old
// Windows programs, in which all bytes are something.
func decodeUnknown(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	// A text that was cut halfway a character is still UTF-8.
	if cut := len(b) - 1; cut > 0 {
		for cut > 0 && len(b)-cut < utf8.UTFMax && !utf8.RuneStart(b[cut]) {
			cut--
		}
		if utf8.Valid(b[:cut]) && !utf8.FullRune(b[cut:]) && bytes.ContainsFunc(b[:cut], func(r rune) bool { return r > 127 }) {
			return string(b[:cut]) + "\ufffd"
		}
	}
	decoded, _ := charmap.Windows1252.NewDecoder().Bytes(b)
	return string(decoded)
}

// Decode reads a body with a Content-Transfer-Encoding. What is not valid is skipped.
func Decode(r io.Reader, encoding string) io.Reader {
	switch encoding {
	case "base64":
		return &lenient{base64.NewDecoder(base64.RawStdEncoding, &onlyBase64{r})}
	case "quoted-printable":
		return &quotedPrintable{r: bufio.NewReader(r)}
	}
	return r
}

func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
}

type onlyBase64 struct{ r io.Reader }

func (o *onlyBase64) Read(p []byte) (int, error) {
	for {
		n, err := o.r.Read(p)
		kept := 0
		for _, c := range p[:n] {
			if isBase64(c) {
				p[kept] = c
				kept++
			}
		}
		if kept > 0 || err != nil {
			return kept, err
		}
	}
}

// lenient ends where the last characters of a base64 text are missing.
type lenient struct{ r io.Reader }

func (l *lenient) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	var corrupt base64.CorruptInputError
	if errors.As(err, &corrupt) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.EOF
	}
	return n, err
}

type quotedPrintable struct {
	r    *bufio.Reader
	rest []byte
	err  error
}

func (q *quotedPrintable) Read(p []byte) (int, error) {
	for len(q.rest) == 0 {
		if q.err != nil {
			return 0, q.err
		}
		var line []byte
		line, q.err = q.r.ReadBytes('\n')
		q.rest = decodeQuotedPrintable(line)
	}
	n := copy(p, q.rest)
	q.rest = q.rest[n:]
	return n, nil
}

// cutLine gives a line of quoted-printable without its line break and the spaces before it,
// and the line break, which is empty after a = at the end.
func cutLine(line []byte) (text, lineBreak []byte) {
	text = bytes.TrimRight(line, "\r\n")
	lineBreak = line[len(text):]
	text = bytes.TrimRight(text, " \t")
	if len(text) > 0 && text[len(text)-1] == '=' {
		return text[:len(text)-1], nil
	}
	return text, lineBreak
}

// decodeQuotedPrintable decodes a line in place.
func decodeQuotedPrintable(line []byte) []byte {
	text, lineBreak := cutLine(line)
	out := line[:0]
	for i := 0; i < len(text); i++ {
		if text[i] == '=' && i+2 < len(text) {
			if _, err := hex.Decode(text[i+1:i+2], text[i+1:i+3]); err == nil {
				out = append(out, text[i+1])
				i += 2
				continue
			}
		}
		out = append(out, text[i])
	}
	return append(out, lineBreak...)
}

// quotedPrintableSize gives how many bytes a line is once it is decoded, without its line
// break, and how many that is.
func quotedPrintableSize(line []byte) (size, lineBreak int64) {
	text, end := cutLine(line)
	size = int64(len(text))
	for i := 0; i < len(text); {
		at := bytes.IndexByte(text[i:], '=')
		if at < 0 {
			break
		}
		i += at + 1
		if i+1 < len(text) && isHex(text[i]) && isHex(text[i+1]) {
			size -= 2
			i += 2
		}
	}
	return size, int64(len(end))
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// maxPreview is how many characters a preview has at most: what JMAP says.
const maxPreview = 256

// preview makes the preview of a message from the start of its first texts.
func preview(plain, html *captured) string {
	for _, text := range []*captured{plain, html} {
		if text == nil {
			continue
		}
		raw, err := io.ReadAll(Decode(bytes.NewReader(text.raw), text.part.Encoding))
		if err != nil {
			continue
		}
		s, _ := DecodeText(raw, text.part.Charset())
		if text.part.Type == "text/html" {
			s = HTMLText(strings.NewReader(s))
		}
		if s = oneLine(s, maxPreview); s != "" {
			return s
		}
	}
	return ""
}

// oneLine puts a text on one line of at most limit characters, without the characters that
// cannot be seen: newsletters fill their preview with those.
func oneLine(s string, limit int) string {
	var b strings.Builder
	count, space := 0, false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r) || r == '\u2800' || r == '\u3164':
			space = count > 0
			continue
		case unicode.IsControl(r) || r == '\u00ad' || r == '\u034f' || r == '\ufeff' ||
			r >= '\u200b' && r <= '\u200f' || r >= '\u2060' && r <= '\u2064':
			continue
		}
		if space {
			if count+2 > limit {
				break
			}
			b.WriteByte(' ')
			count++
			space = false
		}
		if count == limit {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// Text gives a text part as it was written, so one of text/html with its tags. r has the bytes
// of the whole message, and limit is how many of the part are read.
func (p *Part) Text(r io.ReaderAt, limit int64) (string, error) {
	section, err := Section(r, p.Start, p.Start+min(p.End-p.Start, limit))
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(Decode(section, p.Encoding))
	if err != nil {
		return "", err
	}
	text, _ := DecodeText(raw, p.Charset())
	return text, nil
}

// Section gives a part of a file. A small one is read at once: what reads it does that a few
// hundred bytes at a time, and each time the file system is asked for them.
func Section(r io.ReaderAt, start, end int64) (io.Reader, error) {
	if end-start > 256<<10 {
		return io.NewSectionReader(r, start, end-start), nil
	}
	data := make([]byte, max(0, end-start))
	n, err := r.ReadAt(data, start)
	if err == io.EOF {
		err = nil
	}
	return bytes.NewReader(data[:n]), err
}

// HTMLText gives the text of an HTML page, without what a browser does not show.
func HTMLText(r io.Reader) string {
	var b strings.Builder
	tokenizer := html.NewTokenizer(r)
	hidden := 0
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return b.String()
		case html.TextToken:
			if hidden == 0 {
				b.Write(tokenizer.Text())
			}
		case html.StartTagToken:
			name, _ := tokenizer.TagName()
			switch tag := atom.Lookup(name); tag {
			case atom.Head, atom.Style, atom.Script, atom.Title, atom.Template, atom.Noscript:
				hidden++
			case atom.Body:
				// A head without an end.
				hidden = 0
			default:
				if isBlock(tag) {
					b.WriteByte('\n')
				}
			}
		case html.EndTagToken:
			name, _ := tokenizer.TagName()
			switch tag := atom.Lookup(name); tag {
			case atom.Head, atom.Style, atom.Script, atom.Title, atom.Template, atom.Noscript:
				hidden = max(0, hidden-1)
			default:
				if isBlock(tag) {
					b.WriteByte('\n')
				}
			}
		case html.SelfClosingTagToken:
			name, _ := tokenizer.TagName()
			if isBlock(atom.Lookup(name)) {
				b.WriteByte('\n')
			}
		}
	}
}

func isBlock(tag atom.Atom) bool {
	switch tag {
	case atom.P, atom.Br, atom.Div, atom.Tr, atom.Td, atom.Th, atom.Table, atom.Li, atom.Ul, atom.Ol, atom.Hr,
		atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6, atom.Blockquote, atom.Pre, atom.Section, atom.Article,
		atom.Header, atom.Footer, atom.Dd, atom.Dt:
		return true
	}
	return false
}
