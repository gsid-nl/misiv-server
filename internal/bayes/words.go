// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package bayes

import (
	"hash/fnv"
	"io"
	"math"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/message"
)

const (
	// maxWords is how many words of a message count. What comes first says the most, and every
	// word is a row in the database.
	maxWords = 500
	// maxText is how much of one part is looked at.
	maxText = 256 << 10
	// shortest and longest are the lengths of a word, in characters.
	shortest, longest = 3, 24
)

// collector keeps what is in a message, each once.
type collector struct {
	words []uint64
	seen  map[uint64]bool
}

// add adds a word. kind says where it was, because a word in the subject means something
// else than the same one in the text.
func (c *collector) add(kind, word string) {
	if len(c.words) == maxWords {
		return
	}
	h := fnv.New64a()
	io.WriteString(h, kind+":"+word)
	// 63 bits: with some numbers that only fit in an unsigned one, MariaDB does not use the index
	// for a list of them. 0 is for the total, in the database.
	if sum := max(h.Sum64()&math.MaxInt64, 1); !c.seen[sum] {
		c.seen[sum] = true
		c.words = append(c.words, sum)
	}
}

// Words gives what the filter looks at in a message, as numbers: words, and where it came
// from. r has the bytes of the message as it is stored, with the trace of this server on top.
func Words(m *message.Content, r io.ReaderAt) ([]uint64, error) {
	c := &collector{seen: map[uint64]bool{}}
	header := make([]byte, min(m.Body.Start, maxText))
	if n, err := r.ReadAt(header, 0); err != nil && err != io.EOF {
		return nil, err
	} else if fields, err := message.ParseHeader(strings.NewReader(string(header[:n]))); err != nil {
		return nil, err
	} else {
		c.header(m, fields)
	}
	return c.words, c.part(m.Body, r)
}

// inReceived finds the address that this server wrote down.
var inReceived = regexp.MustCompile(`\(\[(?:IPv6:)?([0-9a-fA-F:.]+)\]\)`)

func (c *collector) header(m *message.Content, fields message.Header) {
	first := func(name string) string {
		if list := fields.All(name); len(list) > 0 {
			return list[0].Value()
		}
		return ""
	}
	// The results of the checks, as this server wrote them.
	for _, result := range strings.Split(first("Authentication-Results"), ";") {
		if method, _, _ := strings.Cut(strings.TrimSpace(result), " "); strings.Contains(method, "=") {
			c.add("auth", method)
		}
	}
	if found := inReceived.FindStringSubmatch(first("Received")); found != nil {
		// The network it came from.
		ip := found[1]
		if i := strings.LastIndexByte(ip, '.'); i > 0 {
			c.add("ip", ip[:i])
		} else if parts := strings.Split(ip, ":"); len(parts) > 3 {
			c.add("ip", strings.Join(parts[:3], ":"))
		}
	}
	for _, a := range m.From {
		email := strings.ToLower(a.Email)
		c.add("from", email)
		_, domain, _ := strings.Cut(email, "@")
		c.domain("from", domain)
		c.text("name", a.Name)
	}
	for _, a := range m.ReplyTo {
		_, domain, _ := strings.Cut(strings.ToLower(a.Email), "@")
		c.domain("reply", domain)
	}
	if m.Subject != nil {
		c.text("subject", *m.Subject)
	}
	for _, id := range m.MessageID {
		_, domain, _ := strings.Cut(strings.ToLower(id), "@")
		c.domain("id", domain)
	}
	for _, name := range []string{"X-Mailer", "User-Agent"} {
		c.text("mailer", first(name))
	}
	for name, there := range map[string]bool{
		"to": len(m.To)+len(m.Cc) > 0, "subject": m.Subject != nil, "date": m.SentAt != "", "id": len(m.MessageID) > 0,
		"reply": len(m.InReplyTo) > 0, "list": first("List-Unsubscribe") != "",
	} {
		if there {
			c.add("has", name)
		} else {
			c.add("lacks", name)
		}
	}
}

// domain adds a domain name and the ones it is in, but not the last part alone.
func (c *collector) domain(kind, name string) {
	for strings.Contains(name, ".") {
		c.add(kind, "@"+name)
		_, name, _ = strings.Cut(name, ".")
	}
}

var links = regexp.MustCompile(`(?i)\bhttps?://(?:[^/\s"'<>@]*@)?([a-z0-9.-]+)`)

func (c *collector) part(p *message.Part, r io.ReaderAt) error {
	if p.Message != nil {
		return c.part(p.Message.Body, r)
	}
	for _, part := range p.Parts {
		if err := c.part(part, r); err != nil {
			return err
		}
	}
	if p.Multipart() {
		return nil
	}
	c.add("type", p.Type)
	if name := p.Name(); name != "" {
		c.add("file", strings.ToLower(path.Ext(name)))
	}
	if !strings.HasPrefix(p.Type, "text/") || p.Disposition == "attachment" || len(c.words) == maxWords {
		return nil
	}
	text, err := p.Text(r, maxText)
	if err != nil {
		return err
	}
	for _, link := range links.FindAllStringSubmatch(text, 100) {
		c.domain("link", strings.Trim(strings.ToLower(link[1]), "."))
	}
	if p.Type == "text/html" {
		text = message.HTMLText(strings.NewReader(text))
	}
	c.text("", text)
	return nil
}

// text adds the words in a text.
func (c *collector) text(kind, text string) {
	isWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }
	for len(text) > 0 && len(c.words) < maxWords {
		start := strings.IndexFunc(text, func(r rune) bool { return isWord(r) || strings.ContainsRune("$€£", r) })
		if start < 0 {
			return
		}
		text = text[start:]
		end := 0
		for i, r := range text {
			// A character between two letters belongs to the word: don't, e-mail, 1.000,00.
			if i > 0 && !isWord(r) && !(strings.ContainsRune("'’.,-_@", r) && follows(text[i+utf8.RuneLen(r):], isWord)) {
				break
			}
			end = i + utf8.RuneLen(r)
		}
		c.word(kind, strings.ToLower(text[:end]))
		text = text[end:]
	}
}

func follows(text string, is func(rune) bool) bool {
	r, _ := utf8.DecodeRuneInString(text)
	return text != "" && is(r)
}

func (c *collector) word(kind, word string) {
	if r, _ := utf8.DecodeRuneInString(word); unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai) {
		// There are no spaces between these words: take every two characters.
		runes := []rune(word)
		for i := range len(runes) - 1 {
			c.add(kind, string(runes[i:i+2]))
		}
		return
	}
	if n := utf8.RuneCountInString(word); n >= shortest && n <= longest {
		c.add(kind, word)
	}
}
