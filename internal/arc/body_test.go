// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package arc

import (
	"bytes"
	"math/rand/v2"
	"regexp"
	"testing"
)

// recorder is a hash that keeps what it is given.
type recorder struct{ bytes.Buffer }

func (*recorder) Sum(b []byte) []byte { return b }
func (*recorder) Size() int           { return 0 }
func (*recorder) BlockSize() int      { return 1 }

// Whatever the parts are that a body comes in, the form that is signed is the one of the
// standard, written here as it says it.
func TestBodyForms(t *testing.T) {
	spaces, atEnd, emptyLines := regexp.MustCompile(`[ \t]+`), regexp.MustCompile(` \r\n`), regexp.MustCompile(`(\r\n)+$`)
	random := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"a", "some text", " ", "  ", "\t", "\r\n", "\r\n", "\r\n\r\n", " \r\n", "x y", "é"}
	for range 20_000 {
		body := ""
		for range random.IntN(12) {
			body += pieces[random.IntN(len(pieces))]
		}
		for _, relaxed := range []bool{true, false} {
			want := body
			if relaxed {
				want = atEnd.ReplaceAllString(spaces.ReplaceAllString(want+"\r\n", " "), "\r\n")
			}
			if want = emptyLines.ReplaceAllString(want, ""); want != "" || !relaxed {
				want += "\r\n"
			}
			var got recorder
			w := &bodyWriter{h: &got, relaxed: relaxed}
			for rest := []byte(body); len(rest) > 0; {
				n := 1 + random.IntN(len(rest))
				w.Write(rest[:n])
				rest = rest[n:]
			}
			w.end()
			if got.String() != want {
				t.Fatalf("relaxed %v: %q gives %q, want %q", relaxed, body, got.String(), want)
			}
		}
	}
}
