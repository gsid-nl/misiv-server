// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"bytes"
	"io"
	"testing"
)

func TestSection(t *testing.T) {
	whole := bytes.Repeat([]byte("0123456789abcdef"), 40<<10)
	for _, test := range []struct{ start, end int64 }{
		{0, 0}, {5, 5}, {5, 15}, {0, 256 << 10}, {1, 256<<10 + 2}, {0, 640 << 10}, {640<<10 - 3, 640 << 10}, {640<<10 - 3, 640<<10 + 5}, {700 << 10, 700<<10 + 5},
	} {
		want := []byte{}
		if size := int64(len(whole)); test.start < size {
			want = whole[test.start:min(test.end, size)]
		}
		r, err := Section(bytes.NewReader(whole), test.start, test.end)
		if err != nil {
			t.Fatal(test, err)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%v: %d bytes, %v, want %d", test, len(got), err, len(want))
		}
	}
}
