// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
)

// Version goes up when a text has other words than before, or a page is written in another way.
// A segment with another version is of no use.
const Version = 1

// Kind is where in a message a text is.
type Kind byte

const (
	// Body is what it says, with the names of files.
	Body Kind = 1 + iota
	// People is who it is from and to, and the subject.
	People
	// Header is the header, with everything that is in People as well.
	Header
)

// Page is a part of a segment: an index of the words in some messages, which have the numbers
// 0, 1 and so on in it. Its pages are in the order of their kind and of their words.
type Page struct {
	Kind Kind
	// Words are sorted, with a line break between them.
	Words []byte
	// Lists has for each word the number of bytes of its list, and that list: the messages with
	// the word, each as the difference with the one before. They count from 1 there. All numbers
	// are varints.
	Lists []byte
}

// pageSize is how large a page gets, unless its last word is in very many messages. A search
// reads the Words of all pages, but only the Lists of those with a word it looks for.
const pageSize = 128 << 10

// Builder makes a segment in memory.
type Builder struct {
	kinds [Header + 1]map[string]*list
	size  int
}

type list struct {
	last uint32
	data []byte
}

// Add adds a text of a message, which went through Clip. The messages come in order.
func (b *Builder) Add(message int, kind Kind, text string) {
	if b.kinds[kind] == nil {
		b.kinds[kind] = map[string]*list{}
	}
	known := b.kinds[kind]
	number := uint32(message + 1)
	eachWord(text, func(word string) {
		l := known[word]
		if l == nil {
			l = &list{}
			// Not the word itself: that keeps the whole text in memory.
			known[strings.Clone(word)] = l
			b.size += len(word) + 100
		}
		if l.last == number {
			return
		}
		before := len(l.data)
		l.data = binary.AppendUvarint(l.data, uint64(number-l.last))
		l.last = number
		b.size += len(l.data) - before
	})
}

// Size is about how much memory it takes.
func (b *Builder) Size() int { return b.size }

// Pages gives the pages.
func (b *Builder) Pages(yield func(Page) error) error {
	w := writer{yield: yield}
	for kind, known := range b.kinds {
		for _, word := range slices.Sorted(maps.Keys(known)) {
			if err := w.add(Kind(kind), []byte(word), known[word].data); err != nil {
				return err
			}
		}
	}
	return w.flush()
}

// writer makes pages of words that come in order.
type writer struct {
	page  Page
	yield func(Page) error
}

func (w *writer) add(kind Kind, word, list []byte) error {
	if kind != w.page.Kind || len(w.page.Words)+len(w.page.Lists)+len(word)+len(list) > pageSize {
		if err := w.flush(); err != nil {
			return err
		}
		w.page.Kind = kind
	} else {
		w.page.Words = append(w.page.Words, '\n')
	}
	w.page.Words = append(w.page.Words, word...)
	w.page.Lists = append(binary.AppendUvarint(w.page.Lists, uint64(len(list))), list...)
	return nil
}

func (w *writer) flush() error {
	if len(w.page.Words) == 0 {
		return nil
	}
	page := w.page
	w.page = Page{}
	return w.yield(page)
}

// Source is a segment to merge with others.
type Source struct {
	// Next gives its pages, and one without words after the last.
	Next func() (Page, error)
	// First is the number that its first message gets. The others come after it, or when Kept is
	// there only those for which it is true.
	First int
	Kept  []bool

	// numbers has the new number of each message, counted from 1, and 0 for one that goes.
	numbers     []uint64
	page        Page
	word, words []byte
	lists       []byte
	done        bool
}

// Merge makes one segment of several. Their messages come after each other in the new one.
func Merge(sources []*Source, yield func(Page) error) error {
	w := writer{yield: yield}
	for _, s := range sources {
		number := uint64(s.First)
		for _, kept := range s.Kept {
			if !kept {
				s.numbers = append(s.numbers, 0)
				continue
			}
			number++
			s.numbers = append(s.numbers, number)
		}
		if err := s.next(); err != nil {
			return err
		}
	}
	var all []byte
	for {
		var lowest *Source
		for _, s := range sources {
			if !s.done && (lowest == nil || s.page.Kind < lowest.page.Kind || s.page.Kind == lowest.page.Kind && bytes.Compare(s.word, lowest.word) < 0) {
				lowest = s
			}
		}
		if lowest == nil {
			return w.flush()
		}
		kind, word := lowest.page.Kind, lowest.word
		last := uint64(0)
		all = all[:0]
		for _, s := range sources {
			if s.done || s.page.Kind != kind || !bytes.Equal(s.word, word) {
				continue
			}
			size, n := binary.Uvarint(s.lists)
			if n <= 0 || size > uint64(len(s.lists)-n) {
				return errBroken
			}
			list := s.lists[n : n+int(size)]
			s.lists = s.lists[n+int(size):]
			var err error
			if all, last, err = s.renumber(all, list, last); err != nil {
				return err
			}
			if err := s.next(); err != nil {
				return err
			}
		}
		if len(all) > 0 {
			if err := w.add(kind, word, all); err != nil {
				return err
			}
		}
	}
}

// next goes to the next word.
func (s *Source) next() error {
	if s.words == nil {
		page, err := s.Next()
		if err != nil {
			return err
		}
		if len(page.Words) == 0 {
			s.done = true
			return nil
		}
		s.page, s.words, s.lists = page, page.Words, page.Lists
	}
	var more bool
	if s.word, s.words, more = bytes.Cut(s.words, []byte{'\n'}); !more {
		s.words = nil
	}
	return nil
}

// renumber adds a list to another, with the new numbers of its messages. last is the last
// number in the other.
func (s *Source) renumber(to, list []byte, last uint64) ([]byte, uint64, error) {
	number := uint64(0)
	for len(list) > 0 {
		step, n := binary.Uvarint(list)
		if n <= 0 || step == 0 {
			return nil, 0, errBroken
		}
		list = list[n:]
		number += step
		now := number + uint64(s.First)
		if s.numbers != nil {
			if number > uint64(len(s.numbers)) {
				return nil, 0, errBroken
			}
			if now = s.numbers[number-1]; now == 0 {
				continue
			}
		}
		if now <= last {
			return nil, 0, errBroken
		}
		to = binary.AppendUvarint(to, now-last)
		last = now
	}
	return to, last, nil
}
