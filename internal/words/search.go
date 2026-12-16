// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"slices"
	"strings"
	"unicode/utf8"
)

// Query is a text to look for.
type Query struct {
	pieces []piece
	exact  bool
}

// piece is a part of a Query that is in one word. The word has text in it. What comes before
// that in the word ends with before, or there is nothing, because the punctuation around a word
// is not in the index. The same goes for after. first and last tell that there is nothing.
type piece struct {
	text, before, after string
	first, last         bool
}

// maxPieces is how many words of a long text are looked up. Those are enough to find it.
const maxPieces = 12

// Look prepares to look for a text, which went through Clip.
func Look(text string) Query {
	q := Query{exact: !strings.ContainsAny(text, " \n")}
	var runs []run
	eachRun(text, func(r run) { runs = append(runs, r) })
	if len(runs) > 0 {
		// A text can go on in the word on both sides. What is in the middle has the spaces that
		// it has here.
		runs[0].start = runs[0].start && isSpace(text[0])
		runs[len(runs)-1].end = runs[len(runs)-1].end && isSpace(text[len(text)-1])
	}
	q.exact = q.exact && len(runs) == 1
	for i, r := range runs {
		if r.dense {
			count := 0
			eachPair(r.text, func(pair string) {
				q.pieces = append(q.pieces, piece{text: pair})
				count++
			})
			q.exact = q.exact && count == 1
			continue
		}
		before, word, after := trim(r.text)
		if word == "" {
			q.exact = false
			continue
		}
		q.exact = q.exact && before == "" && after == ""
		// Next to a dense run the word stops as well.
		p := piece{text: word, before: before, after: after, first: r.start || i > 0, last: r.end || i < len(runs)-1}
		q.pieces = append(q.pieces, p)
	}
	if len(q.pieces) > maxPieces {
		// The longest are in the fewest messages.
		slices.SortStableFunc(q.pieces, func(a, b piece) int { return len(b.text) - len(a.text) })
		q.pieces = q.pieces[:maxPieces]
	}
	return q
}

// Exact tells that a message that Find gives has the text for certain. Otherwise it can have
// it, and one that Find does not give has it not.
func (q Query) Exact() bool { return q.exact }

// Empty tells that there is nothing to look up: any message can have the text.
func (q Query) Empty() bool { return len(q.pieces) == 0 }

// fits tells whether a word is one for the piece, which is in it from at.
func (p *piece) fits(word []byte, at int) bool {
	before, after := word[:at], word[at+len(p.text):]
	return (len(before) == 0 || !p.first && bytes.HasSuffix(before, []byte(p.before))) &&
		(len(after) == 0 || !p.last && bytes.HasPrefix(after, []byte(p.after)))
}

// find gives the numbers of the words that fit, of those in a page.
func (p *piece) find(words []byte) (numbers []int) {
	text := []byte(p.text)
	number, counted := 0, 0
	for from := 0; from < len(words); {
		at := bytes.Index(words[from:], text)
		if at < 0 {
			break
		}
		at += from
		start, end := bytes.LastIndexByte(words[:at], '\n')+1, len(words)
		if n := bytes.IndexByte(words[at:], '\n'); n >= 0 {
			end = at + n
		}
		if !p.fits(words[start:end], at-start) {
			_, size := utf8.DecodeRune(words[at:])
			from = at + size
			continue
		}
		number += bytes.Count(words[counted:start], []byte{'\n'})
		counted = start
		numbers = append(numbers, number)
		from = end + 1
	}
	return numbers
}

// Set is a set of messages, by their number in a segment.
type Set []uint64

func newSet(count int) Set { return make(Set, (count+63)/64) }

func (s Set) add(n uint64) bool {
	if n/64 >= uint64(len(s)) {
		return false
	}
	s[n/64] |= 1 << (n % 64)
	return true
}

// Each gives the numbers in order.
func (s Set) Each(yield func(int)) {
	for i, word := range s {
		for ; word != 0; word &= word - 1 {
			yield(64*i + bits.TrailingZeros64(word))
		}
	}
}

// Ask is a Query for some kinds of text. All of it is in one of them.
type Ask struct {
	Query
	Kinds []Kind
}

// errBroken is for an index that cannot be read.
var errBroken = errors.New("the index of words is broken")

// Find gives for each question the messages of a segment that can have the text. Of the pages
// Words has to be there, and load gets the Lists of those that it needs.
func Find(count int, pages []Page, load func(need []int) error, asks []Ask) ([]Set, error) {
	// hits are the words of each page, for each piece of each question.
	hits := make([][][][]int, len(asks))
	var need []int
	for i := range pages {
		needed := false
		for a := range asks {
			if hits[a] == nil {
				hits[a] = make([][][]int, len(asks[a].pieces))
			}
			if !slices.Contains(asks[a].Kinds, pages[i].Kind) {
				continue
			}
			for p := range asks[a].pieces {
				if hits[a][p] == nil {
					hits[a][p] = make([][]int, len(pages))
				}
				hits[a][p][i] = asks[a].pieces[p].find(pages[i].Words)
				needed = needed || len(hits[a][p][i]) > 0
			}
		}
		if needed {
			need = append(need, i)
		}
	}
	if len(need) > 0 {
		if err := load(need); err != nil {
			return nil, err
		}
	}
	found := make([]Set, len(asks))
	for a := range asks {
		found[a] = newSet(count)
		if len(asks[a].pieces) == 0 {
			// Only punctuation, which is not in the index: any message can have that.
			for n := range count {
				found[a].add(uint64(n))
			}
			continue
		}
		for _, kind := range asks[a].Kinds {
			var all Set
			for p := range asks[a].pieces {
				one := newSet(count)
				for i := range pages {
					if pages[i].Kind != kind || hits[a][p] == nil || len(hits[a][p][i]) == 0 {
						continue
					}
					if !pages[i].collect(hits[a][p][i], one) {
						return nil, errBroken
					}
				}
				if all == nil {
					all = one
					continue
				}
				for i := range all {
					all[i] &= one[i]
				}
			}
			for i := range all {
				found[a][i] |= all[i]
			}
		}
	}
	return found, nil
}

// collect adds the messages with some of the words of a page.
func (p *Page) collect(words []int, set Set) bool {
	lists, number := p.Lists, 0
	for _, word := range words {
		for ; ; number++ {
			size, n := binary.Uvarint(lists)
			if n <= 0 || size > uint64(len(lists)-n) {
				return false
			}
			list := lists[n : n+int(size)]
			lists = lists[n+int(size):]
			if number < word {
				continue
			}
			number++
			message := uint64(0)
			for len(list) > 0 {
				step, n := binary.Uvarint(list)
				if n <= 0 || step == 0 {
					return false
				}
				list = list[n:]
				if message += step; !set.add(message - 1) {
					return false
				}
			}
			break
		}
	}
	return true
}
