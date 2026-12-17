// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package uidset

import (
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestSet(t *testing.T) {
	s := Of(Range{5, 7}, Range{1, 2}, Range{3, 3}, Range{6, 9}, Range{20, math.MaxUint32}, Range{30, 40})
	if got := s.String(); got != "1:3,5:9,20:4294967295" {
		t.Errorf("got %s", got)
	}
	var made Set
	for _, n := range []uint32{1, 2, 4, 5, 9} {
		made.Add(n)
	}
	if got := made.String(); got != "1:2,4:5,9" || made.Len() != 5 || made.Last() != 9 {
		t.Errorf("got %s, %d, %d", got, made.Len(), made.Last())
	}
	if empty := (Set{}); empty.String() != "" || empty.Last() != 0 || empty.Has(1) {
		t.Error("an empty set has something")
	}
	if got := (Set{{math.MaxUint32 - 1, math.MaxUint32}}); len(slices.Collect(got.All())) != 2 {
		t.Error("the highest number is not given once")
	}
}

func TestPack(t *testing.T) {
	for _, s := range []Set{nil, {{1, 1}}, {{1, math.MaxUint32}}, {{5, 7}, {9, 9}, {1000, 90000}, {math.MaxUint32, math.MaxUint32}}} {
		packed := s.Pack()
		if got, err := Unpack(packed); err != nil || !slices.Equal(got, s) {
			t.Errorf("%s: got %s, %v", s, got, err)
		}
		if len(packed) > 0 {
			if got, err := Unpack(packed[:len(packed)-1]); err == nil {
				t.Errorf("a part of %s is %s", s, got)
			}
		}
	}
	var large Set
	for n := uint32(1); n < 200_000; n += 2 {
		large.Add(n)
	}
	if n := len(large.Pack()); n != 200_000 {
		t.Errorf("%d bytes", n)
	}
	for _, wrong := range []string{"\x00\x01", "\x01", "\x80", "\x01\x01\x00\x00", "\x02\xff\xff\xff\xff\x0f", "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"} {
		if got, err := Unpack([]byte(wrong)); err == nil {
			t.Errorf("%q is %s", wrong, got)
		}
	}
}

// Every operation gives what it gives with the numbers one by one.
func TestOperations(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	make := func() (Set, []uint32) {
		var ranges []Range
		var all []uint32
		for range random.IntN(8) {
			r := Range{First: 1 + random.Uint32N(40)}
			r.Last = r.First + random.Uint32N(6)
			ranges = append(ranges, r)
			for n := r.First; n <= r.Last; n++ {
				all = append(all, n)
			}
		}
		slices.Sort(all)
		return Of(ranges...), slices.Compact(all)
	}
	for range 5000 {
		a, inA := make()
		b, inB := make()
		if got := slices.Collect(a.All()); !slices.Equal(got, inA) || a.Len() != len(inA) {
			t.Fatalf("%s is not %d", a, inA)
		}
		var both, without []uint32
		for _, n := range inA {
			if slices.Contains(inB, n) {
				both = append(both, n)
			} else {
				without = append(without, n)
			}
		}
		if got := a.Intersect(b); !slices.Equal(slices.Collect(got.All()), both) {
			t.Fatalf("%s and %s: got %s, want %d", a, b, got, both)
		}
		if got := a.Without(b); !slices.Equal(slices.Collect(got.All()), without) {
			t.Fatalf("%s without %s: got %s, want %d", a, b, got, without)
		}
		for n := uint32(1); n < 50; n++ {
			if a.Has(n) != slices.Contains(inA, n) {
				t.Fatalf("%s has %d: %v", a, n, a.Has(n))
			}
		}
	}
}

func TestChunks(t *testing.T) {
	set := Set{{1, 10}, {12, 12}, {20, 24}}
	for _, test := range []struct {
		numbers, ranges int
		want            string
	}{{100, 100, "1:10,12,20:24"}, {4, 100, "1:4 5:8 9:10,12,20 21:24"}, {100, 2, "1:10,12 20:24"}, {5, 1, "1:5 6:10 12 20:24"}} {
		var parts []string
		for part := range set.Chunks(test.numbers, test.ranges) {
			parts = append(parts, part.String())
		}
		if got := strings.Join(parts, " "); got != test.want {
			t.Errorf("%d numbers in %d ranges: %s", test.numbers, test.ranges, got)
		}
	}
	for range (Set{}).Chunks(1, 1) {
		t.Error("nothing has a part")
	}
}
