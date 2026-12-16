// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEachWord(t *testing.T) {
	for text, want := range map[string]string{
		"":                                  "",
		"hello, world!":                     "hello|world",
		"(see \"example.com/a-b\")\n*** ok": "see|example.com/a-b|ok",
		"don't e-mail ada@example.com.":     "don't|e-mail|ada@example.com",
		"東京都 は":                             "東京|京都|は",
		"v2.0の東":                            "v2.0|の東",
		"leuk🎉 «ja»":                        "leuk🎉|ja",
	} {
		var got []string
		eachWord(text, func(word string) { got = append(got, word) })
		if s := strings.Join(got, "|"); s != want {
			t.Errorf("%q: %q, want %q", text, s, want)
		}
	}
}

func TestClip(t *testing.T) {
	x, e, dense := strings.Repeat("x", MaxLength), strings.Repeat("é", MaxLength), strings.Repeat("東", 3*MaxLength)
	for text, want := range map[string]string{
		"a " + x + " b":   "a " + x + " b",
		"a " + x + "y b":  "a " + x + " b",
		e + " b":          e + " b",
		e + "é b\nc":      e + " b\nc",
		dense:             dense,
		dense + x + "y 東": dense + x + " 東",
	} {
		if got := Clip(text); got != want {
			t.Errorf("%q: %q", text, got)
		}
		if got := Clip(Clip(text)); got != want {
			t.Errorf("%q twice: %q", text, got)
		}
	}
}

func TestLook(t *testing.T) {
	for text, want := range map[string]bool{
		"hello": true, "ell": true, "a@b": true, "b.c": true, "東": true, "東京": true, "🎉": true,
		"": false, "hello ": false, "a b": false, "c++": false, "...": false, "東京都": false, "a東": false,
	} {
		if got := Look(text).Exact(); got != want {
			t.Errorf("%q: exact is %v", text, got)
		}
	}
	if n := len(Look(strings.Repeat("many words ", 100)).pieces); n != maxPieces {
		t.Errorf("%d pieces", n)
	}
}

// segment is an index as it is kept, with the texts it was made of.
type segment struct {
	texts [][Header + 1]string
	pages []Page
}

func build(t testing.TB, texts [][Header + 1]string) segment {
	var b Builder
	for n, text := range texts {
		for kind := Body; kind <= Header; kind++ {
			b.Add(n, kind, text[kind])
		}
	}
	s := segment{texts: texts}
	if err := b.Pages(s.add); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *segment) add(p Page) error {
	s.pages = append(s.pages, p)
	return nil
}

// source gives the pages one by one, to merge.
func (s *segment) source(first int, kept []bool) *Source {
	next := 0
	return &Source{First: first, Kept: kept, Next: func() (Page, error) {
		if next == len(s.pages) {
			return Page{}, nil
		}
		next++
		return s.pages[next-1], nil
	}}
}

// find looks in the index as the store does: the lists are only there after load.
func (s *segment) find(t testing.TB, asks ...Ask) []Set {
	pages := slices.Clone(s.pages)
	for i := range pages {
		pages[i].Lists = nil
	}
	found, err := Find(len(s.texts), pages, func(need []int) error {
		for _, i := range need {
			pages[i].Lists = s.pages[i].Lists
		}
		return nil
	}, asks)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// check compares the index with looking in the texts themselves.
func (s *segment) check(t testing.TB, text string, kinds ...Kind) {
	t.Helper()
	q := Look(text)
	found := map[int]bool{}
	s.find(t, Ask{Query: q, Kinds: kinds})[0].Each(func(n int) { found[n] = true })
	for n := range s.texts {
		there := slices.ContainsFunc(kinds, func(k Kind) bool { return strings.Contains(s.texts[n][k], text) })
		if there && !found[n] || q.Exact() && found[n] && !there {
			t.Fatalf("%q in %q, kinds %v: there %v, found %v", text, s.texts[n], kinds, there, found[n])
		}
	}
	for n := range found {
		if n >= len(s.texts) {
			t.Fatalf("%q is in message %d of %d", text, n, len(s.texts))
		}
	}
}

func randomText(letters []rune, length int) string {
	var b strings.Builder
	for range rand.IntN(length + 1) {
		b.WriteRune(letters[rand.IntN(len(letters))])
	}
	return Clip(b.String())
}

// TestRandom compares the index with looking in the texts, for texts of few characters so that
// everything is found often.
func TestRandom(t *testing.T) {
	letters := []rune("aaabb1 .-(@\n東京é«🎉  ")
	for range 300 {
		part := func(count int) segment {
			texts := make([][Header + 1]string, count)
			for n := range texts {
				for kind := Body; kind <= Header; kind++ {
					texts[n][kind] = randomText(letters, 30)
				}
			}
			return build(t, texts)
		}
		segments := []segment{part(rand.IntN(20)), part(1 + rand.IntN(100)), part(rand.IntN(5))}

		// Merged, with some of the messages gone.
		var merged segment
		var sources []*Source
		for i := range segments {
			s := &segments[i]
			first := len(merged.texts)
			if rand.IntN(2) == 0 {
				merged.texts = append(merged.texts, s.texts...)
				sources = append(sources, s.source(first, nil))
				continue
			}
			kept := make([]bool, len(s.texts))
			for n := range kept {
				if kept[n] = rand.IntN(3) > 0; kept[n] {
					merged.texts = append(merged.texts, s.texts[n])
				}
			}
			sources = append(sources, s.source(first, kept))
		}
		if err := Merge(sources, merged.add); err != nil {
			t.Fatal(err)
		}
		again := build(t, merged.texts)
		if !slices.EqualFunc(merged.pages, again.pages, func(a, b Page) bool {
			return a.Kind == b.Kind && string(a.Words) == string(b.Words) && string(a.Lists) == string(b.Lists)
		}) {
			t.Fatal("merging gives another index than making it at once")
		}
		for range 50 {
			text := randomText(letters, 6)
			if rand.IntN(2) == 0 && len(merged.texts) > 0 {
				// A piece of what is there.
				all := []rune(merged.texts[rand.IntN(len(merged.texts))][Body])
				from := rand.IntN(len(all) + 1)
				text = string(all[from : from+rand.IntN(len(all)-from+1)])
			}
			if strings.Contains(text, "\n") {
				continue // nobody can look for that: it is only between texts
			}
			merged.check(t, text, Body)
			merged.check(t, text, People, Body)
		}
	}
}

// TestPages makes an index of many pages.
func TestPages(t *testing.T) {
	texts := make([][Header + 1]string, 3000)
	for n := range texts {
		words := []string{"everywhere", fmt.Sprint("number", n)}
		for range 100 {
			words = append(words, fmt.Sprintf("word%d", rand.IntN(20000)))
		}
		texts[n][Body], texts[n][Header] = strings.Join(words, " "), "everywhere"
	}
	s := build(t, texts)
	if len(s.pages) < 5 {
		t.Errorf("%d pages", len(s.pages))
	}
	for _, p := range s.pages {
		if len(p.Words)+len(p.Lists) > 2*pageSize {
			t.Errorf("a page of %d and %d bytes", len(p.Words), len(p.Lists))
		}
	}
	for _, text := range []string{"everywhere", "number7", "number77", "word1", "word19999", "9", "nowhere", "everywhere number5"} {
		s.check(t, text, Body)
		s.check(t, text, Header)
	}
	// Several questions at once.
	found := s.find(t, Ask{Look("number12"), []Kind{Body}}, Ask{Look("nowhere"), []Kind{Body}}, Ask{Look("everywhere"), []Kind{Header, Body}})
	counts := make([]int, len(found))
	for i := range found {
		found[i].Each(func(int) { counts[i]++ })
	}
	if want := []int{111, 0, 3000}; !slices.Equal(counts, want) {
		t.Errorf("found %v, want %v", counts, want)
	}
}

// FuzzFind reads an index that can be broken: that is an error and never a crash.
func FuzzFind(f *testing.F) {
	s := build(f, [][Header + 1]string{{Body: "hello world"}, {Body: "hello there"}, {Body: "world of words"}})
	f.Add(s.pages[0].Words, s.pages[0].Lists, "o")
	f.Add([]byte("a\nb"), []byte{1, 0, 200}, "b")
	f.Add([]byte("a"), []byte{9, 255, 255, 255, 255, 255, 255, 255, 255, 1}, "a")
	f.Fuzz(func(t *testing.T, words, lists []byte, text string) {
		pages := []Page{{Kind: Body, Words: words, Lists: lists}}
		found, err := Find(3, pages, func([]int) error { return nil }, []Ask{{Look(Clip(text)), []Kind{Body}}})
		if err != nil && !errors.Is(err, errBroken) || err == nil && len(found) != 1 {
			t.Fatalf("%v, %v", found, err)
		}
		s := segment{pages: pages}
		err = Merge([]*Source{s.source(0, nil), s.source(3, []bool{true, false, true})}, func(Page) error { return nil })
		if err != nil && !errors.Is(err, errBroken) {
			t.Fatal(err)
		}
	})
}

// FuzzText compares the index with looking in a text.
func FuzzText(f *testing.F) {
	f.Add("hello (world), 東京都 c++", "lo (wor")
	f.Add("a--b", "a-")
	f.Fuzz(func(t *testing.T, text, part string) {
		if strings.Contains(part, "\n") || !utf8.ValidString(text) || !utf8.ValidString(part) {
			return
		}
		s := build(t, [][Header + 1]string{{Body: Clip(text)}})
		s.check(t, Clip(part), Body)
	})
}
