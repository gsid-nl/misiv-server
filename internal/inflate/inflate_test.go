// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package inflate

import (
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
)

// inflate reads everything, cut in pieces: in gives the size of each piece that comes in, and out
// how much room there is for what comes out.
func inflate(stream []byte, in, out func() int) (text []byte, done bool, err error) {
	var r Reader
	for len(stream) > 0 && !done {
		piece := stream[:min(in(), len(stream))]
		stream = stream[len(piece):]
		for {
			dst := make([]byte, out())
			var written, read int
			written, read, done, err = r.Inflate(dst, piece)
			text, piece = append(text, dst[:written]...), piece[read:]
			if err != nil || done {
				return text, done, err
			}
			if len(piece) == 0 && written < len(dst) {
				break
			}
		}
	}
	return text, done, nil
}

func constant(n int) func() int { return func() int { return n } }

var samples = []string{
	"", "a", "a1 SELECT INBOX\r\n", strings.Repeat("a2 UID FETCH 1:* (FLAGS)\r\n", 5000), strings.Repeat("\x00", 200_000), noise(100_000, 256), noise(100_000, 60), noise(300, 2),
	noise(20_000, 256) + strings.Repeat("x", 12_768) + noise(20_000, 256), words(400_000),
}

func noise(n, kinds int) string {
	r := rand.New(rand.NewPCG(uint64(n), uint64(kinds)))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(kinds))
	}
	return string(b)
}

func words(n int) string {
	r := rand.New(rand.NewPCG(5, 6))
	var b strings.Builder
	for b.Len() < n {
		b.WriteString([]string{"FETCH ", "(FLAGS ", "\\Seen) ", "UID ", "INTERNALDATE ", "\"01-Feb-2026\" ", noise(3, 99)}[r.IntN(7)])
	}
	return b.String()
}

func TestInflate(t *testing.T) {
	for level := flate.HuffmanOnly; level <= flate.BestCompression; level++ {
		for i, text := range samples {
			var stream bytes.Buffer
			w, err := flate.NewWriter(&stream, level)
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(w, text)
			w.Flush()
			// After a flush everything is there, though the stream goes on.
			if got, done, err := inflate(stream.Bytes(), constant(1<<20), constant(1<<20)); string(got) != text || done || err != nil {
				t.Errorf("level %d, sample %d after a flush: %d bytes, %v, %v", level, i, len(got), done, err)
			}
			io.WriteString(w, "the end")
			w.Close()
			r := rand.New(rand.NewPCG(uint64(i), 7))
			for _, pieces := range [][2]func() int{{constant(1), constant(1)}, {constant(1), constant(4096)}, {constant(4096), constant(3)},
				{func() int { return 1 + r.IntN(300) }, func() int { return 1 + r.IntN(5000) }}} {
				if got, done, err := inflate(stream.Bytes(), pieces[0], pieces[1]); string(got) != text+"the end" || !done || err != nil {
					t.Errorf("level %d, sample %d: %d bytes, %v, %v", level, i, len(got), done, err)
				}
			}
		}
	}
}

// A flush that ends in the middle of a byte, as zlib has, also gives everything before it.
func TestHalfByte(t *testing.T) {
	// A block with the fixed codes and "hi", and then only the head of the next block with the code
	// for its end: 3 + 8 + 8 + 7 and 3 + 7 bits.
	var bits uint64
	var count uint
	put := func(value uint64, n uint) { bits |= value << count; count += n }
	code := func(value, n uint) {
		for i := range n {
			put(uint64(value>>(n-1-i)&1), 1)
		}
	}
	put(2, 3)
	code(0x30+'h', 8)
	code(0x30+'i', 8)
	code(0, 7)
	put(2, 3)
	code(0, 7)
	var r Reader
	dst := make([]byte, 10)
	stream := []byte{byte(bits), byte(bits >> 8), byte(bits >> 16), byte(bits >> 24), byte(bits >> 32)}
	if n, read, done, err := r.Inflate(dst, stream[:3]); string(dst[:n]) != "hi" || read != 3 || done || err != nil {
		t.Errorf("%q, %d, %v, %v", dst[:n], read, done, err)
	}
	if n, _, done, err := r.Inflate(dst, stream[3:]); n != 0 || done || err != nil {
		t.Errorf("%d, %v, %v", n, done, err)
	}
}

func TestCorrupt(t *testing.T) {
	for name, stream := range map[string]string{
		"a block of kind 3":             "\x07",
		"a size that is not repeated":   "\x00\x05\x00\x05\x00hello",
		"a match before the start":      "\x4b\x04\x12\x00\x00",
		"lengths that begin with again": "\x04\x00\x00\x00\x00\x00\x00\x00",
		"plain text":                    "a1 SELECT INBOX\r\n",
	} {
		if got, done, err := inflate([]byte(stream), constant(1), constant(100)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %q, %v, %v", name, got, done, err)
		}
	}
}

// Whatever comes in, it is read as Go does.
func FuzzInflate(f *testing.F) {
	for _, text := range samples {
		for _, level := range []int{0, 1, 6, flate.HuffmanOnly} {
			var b bytes.Buffer
			w, _ := flate.NewWriter(&b, level)
			io.WriteString(w, text[:min(len(text), 3000)])
			w.Flush()
			io.WriteString(w, text[:min(len(text), 100)])
			w.Close()
			f.Add(b.Bytes(), uint64(level))
		}
	}
	f.Fuzz(func(t *testing.T, stream []byte, seed uint64) {
		want, wrong := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(stream)), 1<<20))
		if len(want) == 1<<20 {
			return
		}
		r := rand.New(rand.NewPCG(seed, 1))
		got, done, err := inflate(stream, func() int { return 1 + r.IntN(50) }, func() int { return 1 + r.IntN(500) })
		if done != (wrong == nil) || done && !bytes.Equal(got, want) {
			t.Errorf("%d bytes, %v, %v, and Go has %d, %v", len(got), done, err, len(want), wrong)
		}
		if !done && err == nil && !bytes.HasPrefix(got, want) {
			t.Errorf("%d bytes until now, and Go has %d, %v", len(got), len(want), wrong)
		}
	})
}

func BenchmarkInflate(b *testing.B) {
	for name, text := range map[string]string{"words": words(1 << 20), "noise": noise(1<<20, 60)} {
		b.Run(name, func(b *testing.B) {
			var stream bytes.Buffer
			w, _ := flate.NewWriter(&stream, 6)
			io.WriteString(w, text)
			w.Close()
			b.SetBytes(int64(len(text)))
			dst := make([]byte, 32<<10)
			for b.Loop() {
				var r Reader
				for src := stream.Bytes(); ; {
					_, read, done, err := r.Inflate(dst, src)
					if src = src[read:]; done {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
