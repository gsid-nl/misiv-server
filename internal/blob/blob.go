// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package blob stores messages as files that never change, each named by the SHA-256 of
// its bytes.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

// ID is the SHA-256 of a blob's bytes.
type ID [sha256.Size]byte

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Ref is a blob that is stored.
type Ref struct {
	ID   ID
	Size int64
}

var (
	// ErrNotFound: the store has no blob with this ID.
	ErrNotFound = errors.New("blob not found")
	// ErrCorrupt: the bytes are not the ones the ID stands for.
	ErrCorrupt = errors.New("blob does not match its hash")
)

// File is an open blob. It can be read in parts, for a client that asks for one part of a
// message.
type File interface {
	io.ReadSeekCloser
	io.ReaderAt
}

// Store keeps blobs. The database knows which ones there are and which are in use, so
// callers go through internal/store, which keeps the two together.
type Store interface {
	// Put stores the bytes of r, which must have the hash id. When it returns nil the blob
	// survives a power failure: the server answers 250 to a message on that promise.
	// Storing a blob that is there already does nothing.
	Put(ctx context.Context, id ID, r io.Reader) error
	// Open opens a blob, or returns ErrNotFound.
	Open(ctx context.Context, id ID) (File, error)
	// Delete removes a blob. Removing one that is not there is not an error.
	Delete(ctx context.Context, id ID) error
	// Check tells whether the store can be written to now.
	Check(ctx context.Context) error
}
