// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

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

// input is what came in and is not used yet: buffer[start:end]. Most connections wait for a
// command most of the time, so the buffer is only large for the content of a message.
type input struct {
	buffer     []byte
	start, end int
	large      *[largeBuffer]byte
	small      [smallBuffer]byte
}

func (in *input) unread() []byte { return in.buffer[in.start:in.end] }

func (in *input) skip(n int) { in.start += n }

// fill reads once, after making room. What unread gave is not valid after it.
func (in *input) fill(r net.Conn) error {
	in.end = copy(in.buffer, in.unread())
	in.start = 0
	if in.end == len(in.buffer) {
		in.grow()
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

func (in *input) grow() {
	if in.large == nil {
		in.large = largeBuffers.Get().(*[largeBuffer]byte)
		in.use(in.large[:])
	}
}

// shrink gives the large buffer back, when what is in it fits in the small one.
func (in *input) shrink() {
	if in.large != nil && len(in.unread()) < smallBuffer/2 {
		in.use(in.small[:])
		largeBuffers.Put(in.large)
		in.large = nil
	}
}

func (in *input) use(buffer []byte) {
	in.end = copy(buffer, in.unread())
	in.start, in.buffer = 0, buffer
}
