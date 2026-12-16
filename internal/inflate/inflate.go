// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package inflate reads DEFLATE (RFC 1951) from a connection. What Go has for that wants to read on
// until it has enough, and cannot go on after an error. A connection that is compressed has to give
// everything that is in what came in until now, and waiting for more can be interrupted.
package inflate

import (
	"errors"
	"math/bits"
	"slices"
)

// ErrCorrupt is for what is not DEFLATE.
var ErrCorrupt = errors.New("what came in is not compressed as it should be")

const (
	windowSize = 32 << 10
	// The codes of one block: 286 for literals and lengths and 30 for distances, though there are
	// two more of each that mean nothing.
	maxLiterals, maxDistances = 288, 32
)

// state is what comes next.
type state int

const (
	atBlock state = iota
	atStoredSize
	inStored
	atCodeCounts
	atCodeLengths
	atLengths
	inBlock
	inMatch
	atEnd
)

// Reader takes compressed bytes as they come, and gives what is in them. The zero value is ready.
type Reader struct {
	state state
	// last: this is the last block.
	last bool
	// bits are count bits that came in and are not used, the first one lowest.
	bits  uint64
	count uint

	// left is how much there still is of a stored block or of a match, which repeats what was
	// distance bytes ago.
	left, distance int
	// window is what came out last, for matches. It is not larger than what came out.
	window []byte
	at     int

	// For the head of a block with its own codes: how many there are of each, the lengths that
	// are known, and how many that are.
	literals, distances, lengths, known int
	sizes                               [maxLiterals + maxDistances]uint8
	literal, distant                    *table
	own                                 [2]table
}

// Inflate takes src and fills dst. It stops when one of them is used up, and goes on from there the
// next time. done tells that the stream is at its end: nothing after that is looked at.
func (r *Reader) Inflate(dst, src []byte) (written, read int, done bool, err error) {
	for {
		for r.count <= 56 && read < len(src) {
			r.bits |= uint64(src[read]) << r.count
			r.count += 8
			read++
		}
		var more bool
		switch r.state {
		case atBlock:
			more, err = r.block()
		case atStoredSize:
			more, err = r.storedSize()
		case inStored:
			// What is in bits came first.
			for r.left > 0 && r.count >= 8 && written < len(dst) {
				dst[written] = byte(r.bits)
				r.drop(8)
				written++
				r.left--
				r.keep(dst[written-1 : written])
			}
			if r.count == 0 {
				n := copy(dst[written:], src[read:min(len(src), read+r.left)])
				r.keep(dst[written : written+n])
				written, read, r.left = written+n, read+n, r.left-n
			}
			if r.left > 0 {
				if written < len(dst) && read < len(src) {
					continue
				}
				return written, read, false, nil
			}
			r.next()
			more = true
		case atCodeCounts:
			more, err = r.codeCounts()
		case atCodeLengths:
			more, err = r.codeLengths()
		case atLengths:
			more, err = r.readLengths()
		case inBlock:
			var n int
			n, more, err = r.symbols(dst[written:])
			r.keep(dst[written : written+n])
			written += n
		case inMatch:
			var n int
			n, err = r.match(dst[written:])
			written += n
			if more = r.left == 0; more {
				r.state = inBlock
			}
		case atEnd:
			return written, read, true, nil
		}
		if err != nil {
			return written, read, false, err
		}
		// Without more something is missing: room, or what came in.
		if !more && (read == len(src) || written == len(dst)) {
			return written, read, false, nil
		}
	}
}

func (r *Reader) drop(n uint) {
	r.bits >>= n
	r.count -= n
}

// next goes on after a block.
func (r *Reader) next() {
	r.state = atBlock
	if r.last {
		r.state = atEnd
	}
}

// keep puts what came out in the window.
func (r *Reader) keep(out []byte) {
	if len(out) > windowSize {
		out = out[len(out)-windowSize:]
	}
	n := min(len(out), windowSize-len(r.window))
	r.window = append(r.window, out[:n]...)
	for out = out[n:]; len(out) > 0; out = out[n:] {
		n = copy(r.window[r.at:], out)
		r.at = (r.at + n) % windowSize
	}
}

// match writes what it can of a match.
func (r *Reader) match(dst []byte) (written int, err error) {
	if r.distance > len(r.window) {
		return 0, ErrCorrupt
	}
	for r.left > 0 && written < len(dst) {
		// The window goes on at its start, and the match can go on in what it wrote itself.
		from := r.at - r.distance
		if from < 0 {
			from += len(r.window)
		}
		n := copy(dst[written:], r.window[from:min(len(r.window), from+r.left, from+r.distance)])
		r.keep(dst[written : written+n])
		written += n
		r.left -= n
	}
	return written, nil
}

// The methods below do one step. They tell whether that worked: when it did not more has to come
// in, and nothing changed.

func (r *Reader) block() (bool, error) {
	if r.count < 3 {
		return false, nil
	}
	r.last = r.bits&1 != 0
	kind := r.bits >> 1 & 3
	r.drop(3)
	switch kind {
	case 0:
		r.drop(r.count % 8)
		r.state = atStoredSize
	case 1:
		r.literal, r.distant = &fixedLiterals, &fixedDistances
		r.state = inBlock
	case 2:
		r.state = atCodeCounts
	default:
		return false, ErrCorrupt
	}
	return true, nil
}

func (r *Reader) storedSize() (bool, error) {
	if r.count < 32 {
		return false, nil
	}
	size, inverse := uint16(r.bits), uint16(r.bits>>16)
	if size != ^inverse {
		return false, ErrCorrupt
	}
	r.drop(32)
	r.left, r.state = int(size), inStored
	return true, nil
}

func (r *Reader) codeCounts() (bool, error) {
	if r.count < 14 {
		return false, nil
	}
	r.literals, r.distances, r.lengths = int(r.bits&31)+257, int(r.bits>>5&31)+1, int(r.bits>>10&15)+4
	r.drop(14)
	if r.literals > 286 || r.distances > 30 {
		return false, ErrCorrupt
	}
	r.known, r.state = 0, atCodeLengths
	clear(r.sizes[:])
	return true, nil
}

// lengthOrder is the order of the lengths of the codes for lengths.
var lengthOrder = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

func (r *Reader) codeLengths() (bool, error) {
	for ; r.known < r.lengths; r.known++ {
		if r.count < 3 {
			return false, nil
		}
		r.sizes[lengthOrder[r.known]] = uint8(r.bits & 7)
		r.drop(3)
	}
	r.literal = &r.own[0]
	if !r.literal.make(r.sizes[:19]) {
		return false, ErrCorrupt
	}
	clear(r.sizes[:])
	r.known, r.state = 0, atLengths
	return true, nil
}

func (r *Reader) readLengths() (bool, error) {
	total := r.literals + r.distances
	for r.known < total {
		symbol, size := r.literal.find(r.bits)
		if size == 0 && r.count >= maxBits {
			return false, ErrCorrupt
		}
		if size == 0 || size > r.count {
			return false, nil
		}
		if symbol < 16 {
			r.drop(size)
			r.sizes[r.known] = uint8(symbol)
			r.known++
			continue
		}
		// 16 repeats the one before, and 17 and 18 are that many zeros.
		extra, times, value := uint(2), 3, uint8(0)
		switch symbol {
		case 16:
			if r.known == 0 {
				return false, ErrCorrupt
			}
			value = r.sizes[r.known-1]
		case 17:
			extra = 3
		case 18:
			extra, times = 7, 11
		}
		if size+extra > r.count {
			return false, nil
		}
		times += int(r.bits >> size & (1<<extra - 1))
		if r.known+times > total {
			return false, ErrCorrupt
		}
		r.drop(size + extra)
		for range times {
			r.sizes[r.known] = value
			r.known++
		}
	}
	if r.sizes[256] == 0 {
		// It could never end.
		return false, ErrCorrupt
	}
	r.literal, r.distant = &r.own[0], &r.own[1]
	if !r.literal.make(r.sizes[:r.literals]) || !r.distant.make(r.sizes[r.literals:total]) {
		return false, ErrCorrupt
	}
	r.state = inBlock
	return true, nil
}

// The lengths from code 257, and the distances: where each one begins, and how many bits are added.
var (
	lengthBase    = [29]uint16{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lengthExtra   = [29]uint8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distanceBase  = [30]uint16{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distanceExtra = [30]uint8{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
)

// symbols reads literals for as long as there are, and then the length and distance of a match or
// the end of the block.
func (r *Reader) symbols(dst []byte) (written int, more bool, err error) {
	for {
		symbol, size := r.literal.find(r.bits)
		if size == 0 && r.count >= maxBits {
			return written, false, ErrCorrupt
		}
		if size == 0 || size > r.count {
			return written, false, nil
		}
		if symbol < 256 {
			if written == len(dst) {
				return written, false, nil
			}
			dst[written] = byte(symbol)
			written++
			r.drop(size)
			continue
		}
		if symbol == 256 {
			r.drop(size)
			r.next()
			return written, true, nil
		}
		if symbol -= 257; int(symbol) >= len(lengthBase) {
			return written, false, ErrCorrupt
		}
		// All of it is at most 15 + 5 + 15 + 13 bits.
		rest := r.bits >> size
		extra := uint(lengthExtra[symbol])
		length := int(lengthBase[symbol]) + int(rest&(1<<extra-1))
		size += extra
		rest >>= extra
		symbol, more := r.distant.find(rest)
		if more == 0 && r.count >= size+maxBits || more != 0 && int(symbol) >= len(distanceBase) {
			return written, false, ErrCorrupt
		}
		if more == 0 || size+more > r.count {
			return written, false, nil
		}
		rest >>= more
		extra = uint(distanceExtra[symbol])
		if size += more + extra; size > r.count {
			return written, false, nil
		}
		r.distance = int(distanceBase[symbol]) + int(rest&(1<<extra-1))
		r.drop(size)
		r.left, r.state = length, inMatch
		return written, true, nil
	}
}

const (
	maxBits  = 15
	fastBits = 9
)

// table finds the symbol that a code stands for.
type table struct {
	// fast is for the codes of at most fastBits bits: the symbol times 16 and the size of the code,
	// by the bits that come next.
	fast [1 << fastBits]uint16
	// counts is how many codes there are of each size, and symbols what they stand for, in the
	// order of the codes.
	counts  [maxBits + 1]uint16
	symbols [maxLiterals]uint16
}

// make fills the table for codes of these sizes, where 0 is a symbol without a code. It tells
// whether that is possible.
func (t *table) make(sizes []uint8) bool {
	*t = table{}
	for _, size := range sizes {
		t.counts[size]++
	}
	t.counts[0] = 0
	left, used := 1, 0
	var code, at [maxBits + 2]int
	for size := 1; size <= maxBits; size++ {
		n := int(t.counts[size])
		if left = left<<1 - n; left < 0 {
			return false
		}
		used += n
		at[size+1] = at[size] + n
		code[size+1] = (code[size] + n) << 1
	}
	if left > 0 && used > 0 && (used > 1 || t.counts[1] == 0) {
		// Some codes would mean nothing. One code alone is the exception.
		return false
	}
	for symbol, size := range sizes {
		if size == 0 {
			continue
		}
		t.symbols[at[size]] = uint16(symbol)
		at[size]++
		if size <= fastBits {
			// The first bit of a code is its highest, but the first that comes in is the lowest.
			first := int(bits.Reverse16(uint16(code[size])) >> (16 - size))
			for i := first; i < len(t.fast); i += 1 << size {
				t.fast[i] = uint16(symbol)<<4 | uint16(size)
			}
		}
		code[size]++
	}
	return true
}

// find gives the symbol of the code that comes next, and the size of that code or 0 when there is
// no such code. The code can have more bits than came in.
func (t *table) find(next uint64) (symbol uint16, size uint) {
	if found := t.fast[next&(1<<fastBits-1)]; found != 0 {
		return found >> 4, uint(found & 15)
	}
	code, first, at := 0, 0, 0
	for size := 1; size <= maxBits; size++ {
		code |= int(next & 1)
		next >>= 1
		n := int(t.counts[size])
		if code-n < first {
			return t.symbols[at+code-first], uint(size)
		}
		at += n
		first = (first + n) << 1
		code <<= 1
	}
	return 0, 0
}

// The codes of a block that does not bring its own.
var fixedLiterals, fixedDistances = fixed()

func fixed() (literals, distances table) {
	sizes := slices.Concat(slices.Repeat([]uint8{8}, 144), slices.Repeat([]uint8{9}, 112), slices.Repeat([]uint8{7}, 24), slices.Repeat([]uint8{8}, 8))
	literals.make(sizes)
	distances.make(slices.Repeat([]uint8{5}, 32))
	return literals, distances
}
