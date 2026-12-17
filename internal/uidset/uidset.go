// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package uidset has sets of the numbers of messages in IMAP, as ranges: a mailbox with
// 100,000 messages is mostly one range.
package uidset

import (
	"encoding/binary"
	"errors"
	"iter"
	"math"
	"slices"
	"strconv"
)

// Range is the numbers from First to Last, both included.
type Range struct{ First, Last uint32 }

// Len is how many numbers are in it.
func (r Range) Len() int { return int(r.Last-r.First) + 1 }

// Set is a set of numbers: ranges from low to high, with something missing between any two.
type Set []Range

// Of makes a set of ranges in any order, which can overlap.
func Of(ranges ...Range) Set {
	slices.SortFunc(ranges, func(a, b Range) int { return int(int64(a.First) - int64(b.First)) })
	var s Set
	for _, r := range ranges {
		if last := len(s) - 1; last >= 0 && uint64(r.First) <= uint64(s[last].Last)+1 {
			s[last].Last = max(s[last].Last, r.Last)
			continue
		}
		s = append(s, r)
	}
	return s
}

// Add adds a number that is higher than all others.
func (s *Set) Add(n uint32) {
	if last := len(*s) - 1; last >= 0 && (*s)[last].Last+1 == n {
		(*s)[last].Last = n
		return
	}
	*s = append(*s, Range{n, n})
}

// Len is how many numbers are in the set.
func (s Set) Len() int {
	n := 0
	for _, r := range s {
		n += r.Len()
	}
	return n
}

// find gives the index of the first range that ends at n or above it.
func (s Set) find(n uint32) int {
	i, _ := slices.BinarySearchFunc(s, n, func(r Range, n uint32) int {
		if r.Last < n {
			return -1
		}
		return 1
	})
	return i
}

// Has tells whether a number is in the set.
func (s Set) Has(n uint32) bool {
	i := s.find(n)
	return i < len(s) && s[i].First <= n
}

// Last is the highest number, or 0 for an empty set.
func (s Set) Last() uint32 {
	if len(s) == 0 {
		return 0
	}
	return s[len(s)-1].Last
}

// Intersect gives the numbers that are in both sets.
func (s Set) Intersect(other Set) Set {
	var both Set
	for i, j := 0, 0; i < len(s) && j < len(other); {
		if first, last := max(s[i].First, other[j].First), min(s[i].Last, other[j].Last); first <= last {
			both = append(both, Range{first, last})
		}
		if s[i].Last < other[j].Last {
			i++
		} else {
			j++
		}
	}
	return both
}

// Without gives the numbers of s that are not in the other set.
func (s Set) Without(other Set) Set {
	var left Set
	j := 0
	for _, r := range s {
		first := uint64(r.First)
		for ; j < len(other) && other[j].Last < r.First; j++ {
		}
		for k := j; k < len(other) && other[k].First <= r.Last; k++ {
			if uint64(other[k].First) > first {
				left = append(left, Range{uint32(first), other[k].First - 1})
			}
			first = uint64(other[k].Last) + 1
		}
		if first <= uint64(r.Last) {
			left = append(left, Range{uint32(first), r.Last})
		}
	}
	return left
}

// All gives the numbers from low to high.
func (s Set) All() iter.Seq[uint32] {
	return func(yield func(uint32) bool) {
		for _, r := range s {
			for n := uint64(r.First); n <= uint64(r.Last); n++ {
				if !yield(uint32(n)) {
					return
				}
			}
		}
	}
}

// Append writes the set as IMAP does, such as 1:3,5.
func (s Set) Append(b []byte) []byte {
	for i, r := range s {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendUint(b, uint64(r.First), 10)
		if r.Last != r.First {
			b = append(b, ':')
			b = strconv.AppendUint(b, uint64(r.Last), 10)
		}
	}
	return b
}

func (s Set) String() string { return string(s.Append(nil)) }

// Pack writes the set in few bytes, for Unpack.
func (s Set) Pack() []byte {
	var b []byte
	before := uint32(0)
	for _, r := range s {
		b = binary.AppendUvarint(b, uint64(r.First-before))
		b = binary.AppendUvarint(b, uint64(r.Last-r.First))
		before = r.Last
	}
	return b
}

// Unpack reads what Pack wrote.
func Unpack(b []byte) (Set, error) {
	var s Set
	before := uint64(0)
	for len(b) > 0 {
		gap, n := binary.Uvarint(b)
		more, m := binary.Uvarint(b[max(n, 0):])
		if n <= 0 || m <= 0 || gap == 0 || gap > math.MaxUint32 || more > math.MaxUint32 || before+gap+more > math.MaxUint32 {
			return nil, errors.New("not a set of numbers")
		}
		first := before + gap
		before = first + more
		s = append(s, Range{uint32(first), uint32(before)})
		b = b[n+m:]
	}
	return s, nil
}

// Chunks cuts the set in sets of at most numbers numbers in at most ranges ranges.
func (s Set) Chunks(numbers, ranges int) iter.Seq[Set] {
	return func(yield func(Set) bool) {
		var part Set
		left := numbers
		for _, r := range s {
			for {
				piece := r
				if r.Len() > left {
					piece.Last = r.First + uint32(left) - 1
				}
				part = append(part, piece)
				left -= piece.Len()
				if left == 0 || len(part) == ranges {
					if !yield(part) {
						return
					}
					part, left = nil, numbers
				}
				if piece.Last == r.Last {
					break
				}
				r.First = piece.Last + 1
			}
		}
		if len(part) > 0 {
			yield(part)
		}
	}
}
