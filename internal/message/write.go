// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime/quotedprintable"
	"slices"
	"strings"
	"unicode"
)

func isPlain(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) && !strings.Contains(s, "=?")
}

// FormatPhrase writes a name: as it is, in quotes, or in encoded words.
func FormatPhrase(s string) string {
	s = strings.TrimSpace(s)
	if !isPlain(s) || len(s) > 500 {
		return encodeWords(s)
	}
	if strings.ContainsAny(s, `()<>[]:;@\,."`) {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return s
}

// FormatText writes a text such as a subject.
func FormatText(s string) string {
	long := slices.ContainsFunc(strings.Split(s, " "), func(word string) bool { return len(word) > 500 })
	if isPlain(s) && !long {
		return s
	}
	return encodeWords(s)
}

// encodeWords writes a text as encoded words (RFC 2047). They can have 75 characters; with a
// few less the name of the field fits on the line too.
func encodeWords(s string) string {
	const start, most = "=?utf-8?q?", 64 - len("=?utf-8?q??=")
	var words []string
	var word strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		var piece string
		switch {
		case r == ' ':
			piece = "_"
		case r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("!*+-/", r)):
			piece = string(r)
		default:
			for _, b := range []byte(string(r)) {
				piece += fmt.Sprintf("=%02X", b)
			}
		}
		if word.Len()+len(piece) > most {
			words = append(words, start+word.String()+"?=")
			word.Reset()
		}
		word.WriteString(piece)
	}
	return strings.Join(append(words, start+word.String()+"?="), " ")
}

// WriteField writes a field, folded where it has a space so lines stay short. value has the space
// after the colon too. One that has line breaks is written as it is.
func WriteField(w *bufio.Writer, name, value string) {
	w.WriteString(name + ":")
	if strings.Contains(value, "\r\n") {
		w.WriteString(value + "\r\n")
		return
	}
	length, empty := len(name)+1, true
	for i, word := range strings.Split(value, " ") {
		if i > 0 {
			if !empty && word != "" && length+1+len(word) > 76 {
				w.WriteString("\r\n")
				length = 0
			}
			w.WriteByte(' ')
			length++
		}
		w.WriteString(word)
		length += len(word)
		empty = empty && word == ""
	}
	w.WriteString("\r\n")
}

// WriteText writes a text in the encoding that is the easiest to read.
func WriteText(w *bufio.Writer, text string) error {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	plain, others := true, 0
	for line := range strings.Lines(text) {
		plain = plain && len(line) < 900 && !strings.HasPrefix(line, "From ")
	}
	for i := range len(text) {
		if c := text[i]; c >= 128 || c < ' ' && c != '\n' && c != '\t' {
			others++
		}
	}
	text = strings.ReplaceAll(text, "\n", "\r\n")
	switch {
	case plain && others == 0:
		WriteField(w, "Content-Transfer-Encoding", " 7bit")
		w.WriteString("\r\n")
		_, err := w.WriteString(text)
		return err
	case others > len(text)/4:
		WriteField(w, "Content-Transfer-Encoding", " base64")
		w.WriteString("\r\n")
		return WriteBase64(w, strings.NewReader(text))
	}
	WriteField(w, "Content-Transfer-Encoding", " quoted-printable")
	var encoded strings.Builder
	encoded.WriteString("\r\n")
	q := quotedprintable.NewWriter(&encoded)
	if _, err := q.Write([]byte(text)); err != nil {
		return err
	}
	if err := q.Close(); err != nil {
		return err
	}
	// Some servers put a > before a line that starts with From, which breaks the signature.
	_, err := w.WriteString(strings.ReplaceAll(encoded.String(), "\r\nFrom ", "\r\n=46rom "))
	return err
}

// WriteBase64 writes bytes as lines of base64.
func WriteBase64(w *bufio.Writer, r io.Reader) error {
	in := bufio.NewReaderSize(r, 64<<10)
	raw := make([]byte, 57)
	line := bytes.Repeat([]byte("\r\n"), 39) // 76 characters and a line break
	for {
		n, err := io.ReadFull(in, raw)
		if n == len(raw) {
			base64.StdEncoding.Encode(line, raw)
			line[76], line[77] = '\r', '\n'
			if _, err := w.Write(line); err != nil {
				return err
			}
			continue
		}
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		_, err = w.WriteString(base64.StdEncoding.EncodeToString(raw[:n]))
		return err
	}
}
