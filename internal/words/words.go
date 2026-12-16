// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package words is an index of the words in messages, to search in the text of all messages of
// an account without reading them.
//
// A search looks for a part of a text, as IMAP wants: "ell" is in "hello". For that the index
// has every word there is, and a search looks at all of them, which is a few megabytes for
// 100,000 messages. A word is what is between two spaces, without the punctuation around it. So
// for a text without spaces the index knows for certain in which messages it is. For one with
// spaces it knows which messages have all the words, and those have to be looked at.
//
// Chinese, Japanese, Thai and some other languages have no spaces between words. There every two
// characters next to each other are a word.
package words

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLength is how many characters of a word are looked at. A longer one is nothing that
// somebody wrote: a link with a code in it, or a file as text.
const MaxLength = 100

// Clip cuts the words of a text off that are too long. A text goes through it before it is
// looked in or put in an index, and so does the text to look for.
func Clip(text string) string {
	long, run := false, 0
	for i := range len(text) {
		if run++; isSpace(text[i]) {
			run = 0
		} else if run > MaxLength {
			long = true
			break
		}
	}
	if !long {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	run = 0
	for _, r := range text {
		if run++; r < utf8.RuneSelf && isSpace(byte(r)) || isDense(r) {
			run = 0
		}
		if run <= MaxLength {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isSpace tells what is between words. The line break is between two texts.
func isSpace(c byte) bool { return c == ' ' || c == '\n' }

// isDense tells whether a character is of a language without spaces between words.
func isDense(r rune) bool {
	return r >= 0x0E00 && unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai, unicode.Lao, unicode.Khmer,
		unicode.Myanmar, unicode.Tibetan)
}

// isOutside tells whether a character is no part of a word when it is at the start or the end.
func isOutside(r rune) bool {
	if r < utf8.RuneSelf {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}
	return unicode.IsPunct(r)
}

// trim takes off what is around a word.
func trim(s string) (before, word, after string) {
	start := strings.IndexFunc(s, func(r rune) bool { return !isOutside(r) })
	if start < 0 {
		return s, "", ""
	}
	last := strings.LastIndexFunc(s, func(r rune) bool { return !isOutside(r) })
	_, size := utf8.DecodeRuneInString(s[last:])
	return s[:start], s[start : last+size], s[last+size:]
}

// run is a part of a text without spaces in it, and all dense characters or none.
type run struct {
	text  string
	dense bool
	// start and end tell that there is a space next to it, or an end of the text.
	start, end bool
}

// eachRun gives the runs of a text.
func eachRun(text string, yield func(run)) {
	for i := 0; i < len(text); {
		if isSpace(text[i]) {
			i++
			continue
		}
		start, ascii := i, true
		for ; i < len(text) && !isSpace(text[i]); i++ {
			ascii = ascii && text[i] < utf8.RuneSelf
		}
		word := text[start:i]
		if ascii {
			yield(run{text: word, start: true, end: true})
			continue
		}
		from, was := 0, false
		for at, r := range word {
			if dense := isDense(r); dense != was {
				if at > 0 {
					yield(run{text: word[from:at], dense: was, start: from == 0})
				}
				from, was = at, dense
			}
		}
		yield(run{text: word[from:], dense: was, start: from == 0, end: true})
	}
}

// eachWord gives the words of a text, some of them more than once.
func eachWord(text string, yield func(string)) {
	eachRun(text, func(r run) {
		if !r.dense {
			if _, word, _ := trim(r.text); word != "" {
				yield(word)
			}
			return
		}
		eachPair(r.text, yield)
	})
}

// eachPair gives every two characters next to each other, or the only one.
func eachPair(text string, yield func(string)) {
	_, first := utf8.DecodeRuneInString(text)
	if first == len(text) {
		yield(text)
		return
	}
	for start, end := 0, first; end < len(text); {
		_, size := utf8.DecodeRuneInString(text[end:])
		yield(text[start : end+size])
		start, end = end, end+size
	}
}
