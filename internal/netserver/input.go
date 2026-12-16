// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package netserver

import (
	"io"
	"net"
	"sync"
)

const (
	smallBuffer = 4 << 10
	largeBuffer = 64 << 10
)

var largeBuffers = sync.Pool{New: func() any { return new([largeBuffer]byte) }}

// Input is what came in and is not used yet: buffer[start:end]. Most connections wait for a
// command most of the time, so the buffer is only large for the content of a message.
type Input struct {
	buffer     []byte
	start, end int
	large      *[largeBuffer]byte
	small      [smallBuffer]byte
}

// Unread is what is there to use.
func (in *Input) Unread() []byte { return in.buffer[in.start:in.end] }

// Skip tells that the next n bytes were used.
func (in *Input) Skip(n int) { in.start += n }

// Fill reads once, after making room. What Unread gave is not valid after it.
func (in *Input) Fill(r net.Conn) error {
	if in.buffer == nil {
		in.buffer = in.small[:]
	}
	in.end = copy(in.buffer, in.Unread())
	in.start = 0
	if in.end == len(in.buffer) {
		in.Grow()
	}
	n, err := r.Read(in.buffer[in.end:])
	in.end += n
	if n > 0 {
		return nil
	}
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Grow makes the buffer large.
func (in *Input) Grow() {
	if in.large == nil {
		in.large = largeBuffers.Get().(*[largeBuffer]byte)
		in.use(in.large[:])
	}
}

// Shrink gives the large buffer back, when what is in it fits in the small one.
func (in *Input) Shrink() {
	if in.large != nil && len(in.Unread()) < smallBuffer/2 {
		in.use(in.small[:])
		largeBuffers.Put(in.large)
		in.large = nil
	}
}

func (in *Input) use(buffer []byte) {
	in.end = copy(buffer, in.Unread())
	in.start, in.buffer = 0, buffer
}
