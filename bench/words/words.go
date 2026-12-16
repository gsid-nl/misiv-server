// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package words makes the texts of messages for a benchmark that searches in them: words that
// are as common and as rare as those of a language. The same message always has the same text.
package words

import (
	"math/rand/v2"
	"strings"
)

// count is how many words there are, about what is in the mail of one person.
const count = 60_000

var list = func() []string {
	random := rand.New(rand.NewPCG(1, 1))
	known := map[string]bool{}
	var list []string
	for len(list) < count {
		var b strings.Builder
		for range 2 + random.IntN(4) {
			b.WriteByte("bcdfghklmnprstvwz"[random.IntN(17)])
			b.WriteByte("aeiou"[random.IntN(5)])
		}
		if word := b.String(); !known[word] {
			known[word] = true
			list = append(list, word)
		}
	}
	return list
}()

// Word gives a word, 0 for the most common one.
func Word(rank int) string { return list[rank] }

// Text gives the text of message n, of about size bytes.
func Text(n, size int) string {
	random := rand.New(rand.NewPCG(uint64(n), 2))
	common := rand.NewZipf(random, 1.07, 3, count-1)
	var b strings.Builder
	for line := 0; b.Len() < size; {
		word := list[common.Uint64()]
		if line += len(word) + 1; line > 75 {
			b.WriteString("\r\n")
			line = len(word)
		} else if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(word)
	}
	b.WriteString(".\r\n")
	return b.String()
}
