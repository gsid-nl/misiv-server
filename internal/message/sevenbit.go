// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bufio"
	"bytes"
	"mime/quotedprintable"
	"slices"
	"strings"
)

// SevenBit makes a message with 8-bit text fit a server that only takes 7-bit (RFC 6152): a part
// with 8-bit bytes gets the encoding quoted-printable, or base64 when it is no text. A part that
// says it is 8bit and is 7-bit now says so. The header has to be ASCII already. A DKIM signature of
// the body does not fit after this; that is so with every server that does it.
func SevenBit(data []byte) []byte {
	c, err := Parse(bytes.NewReader(data))
	if err != nil || c.Body == nil {
		return data
	}
	var edits []edit
	collect(c.Body, data, &edits)
	if len(edits) == 0 && !eightBit(data) {
		return data
	}
	slices.SortFunc(edits, func(a, b edit) int { return int(a.start - b.start) })
	var out bytes.Buffer
	out.Grow(len(data) + len(data)/3)
	at := int64(0)
	for _, e := range edits {
		if e.start < at {
			continue // within one that is done
		}
		out.Write(data[at:e.start])
		out.Write(e.with)
		at = e.end
	}
	out.Write(data[at:])
	// What is left between the parts is not shown: it only has to be 7-bit.
	result := out.Bytes()
	if !mime(data[:c.Body.Start]) {
		// Without it the encoding means nothing to a mail program.
		if end := bytes.Index(result, []byte("\r\n\r\n")); end >= 0 {
			result = slices.Insert(result, end+2, []byte("MIME-Version: 1.0\r\n")...)
		}
	}
	for i, b := range result {
		if b >= 0x80 {
			result[i] = '?'
		}
	}
	return result
}

// edit puts with in the place of the bytes from start to end.
type edit struct {
	start, end int64
	with       []byte
}

func collect(p *Part, data []byte, edits *[]edit) {
	switch {
	case p.Multipart():
		relabel(p, data, edits)
		for _, child := range p.Parts {
			collect(child, data, edits)
		}
	case p.Message != nil:
		relabel(p, data, edits)
		if p.Message.Body != nil {
			collect(p.Message.Body, data, edits)
		}
	case p.Encoding == "base64" || p.Encoding == "quoted-printable":
	case !eightBit(data[p.Start:p.End]):
		relabel(p, data, edits)
	default:
		var body bytes.Buffer
		encoding := "base64"
		if strings.HasPrefix(p.Type, "text/") {
			encoding = "quoted-printable"
			q := quotedprintable.NewWriter(&body)
			q.Write(data[p.Start:p.End])
			q.Close()
		} else {
			w := bufio.NewWriter(&body)
			WriteBase64(w, bytes.NewReader(data[p.Start:p.End]))
			w.Flush()
		}
		header := withEncoding(data[p.Header:p.Start], encoding)
		*edits = append(*edits, edit{p.Header, p.End, append(header, body.Bytes()...)})
	}
}

// relabel has a part that says it is 8bit say 7bit.
func relabel(p *Part, data []byte, edits *[]edit) {
	if p.Encoding == "8bit" || p.Encoding == "binary" {
		*edits = append(*edits, edit{p.Header, p.Start, withEncoding(data[p.Header:p.Start], "7bit")})
	}
}

// mime tells whether a header has MIME-Version.
func mime(header []byte) bool {
	for line := range bytes.Lines(header) {
		if name, _, ok := bytes.Cut(line, []byte(":")); ok && strings.EqualFold(string(bytes.TrimSpace(name)), "MIME-Version") {
			return true
		}
	}
	return false
}

func eightBit(b []byte) bool {
	return slices.ContainsFunc(b, func(c byte) bool { return c >= 0x80 })
}

// withEncoding gives a header with another Content-Transfer-Encoding, which ends in an empty line.
func withEncoding(header []byte, encoding string) []byte {
	var out []byte
	skipping := false
	for line := range bytes.Lines(header) {
		folded := len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
		if folded && skipping {
			continue
		}
		skipping = false
		name, _, ok := bytes.Cut(line, []byte(":"))
		if !folded && ok && strings.EqualFold(string(bytes.TrimSpace(name)), "Content-Transfer-Encoding") {
			skipping = true
			continue
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			out = append(out, "Content-Transfer-Encoding: "+encoding+"\r\n"...)
		}
		out = append(out, line...)
	}
	return out
}
