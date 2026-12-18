// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package blob stores messages as files that never change, each named by the SHA-256 of
// its bytes.
package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
)

// ID is the SHA-256 of a blob's bytes.
type ID [sha256.Size]byte

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// ParseID reads the ID that String wrote.
func ParseID(s string) (ID, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(ID{}) {
		return ID{}, errors.New("not the ID of a blob")
	}
	return ID(b), nil
}

// Ref is a blob that is stored.
type Ref struct {
	ID   ID
	Size int64
}

// Blob is a blob in memory.
type Blob struct {
	ID   ID
	Data []byte
}

// File opens it, as a Store does.
func (b Blob) File() File { return memoryFile{bytes.NewReader(b.Data)} }

type memoryFile struct{ *bytes.Reader }

func (memoryFile) Close() error { return nil }

var (
	// ErrNotFound: the store has no blob with this ID.
	ErrNotFound = errors.New("blob not found")
	// ErrCorrupt: the bytes are not the ones the ID stands for.
	ErrCorrupt = errors.New("blob does not match its hash")
)

type accountKey struct{}

// ForAccount says which account a blob is stored for, so that a store that keeps the blobs of an
// account together puts it with them.
func ForAccount(ctx context.Context, account uint64) context.Context {
	return context.WithValue(ctx, accountKey{}, account)
}

// AccountOf gives the account of ForAccount, or 0.
func AccountOf(ctx context.Context) uint64 {
	account, _ := ctx.Value(accountKey{}).(uint64)
	return account
}

// File is an open blob. It can be read in parts, for a client that asks for one part of a
// message.
type File interface {
	io.ReadSeekCloser
	io.ReaderAt
}

// Store keeps blobs. The database knows which ones there are and which are in use, so
// callers go through internal/store, which keeps the two together.
type Store interface {
	// Put stores what is in the spool, which nobody may write to any more. When it returns
	// nil the blob survives a power failure: the server answers 250 to a message on that
	// promise. Storing a blob that is there already does nothing.
	Put(ctx context.Context, content *Spool) error
	// PutAll is Put for many small blobs, with the same promise for all of them once it
	// returns nil.
	PutAll(ctx context.Context, blobs []Blob) error
	// Open opens a blob, or returns ErrNotFound.
	Open(ctx context.Context, id ID) (File, error)
	// Delete removes a blob. Removing one that is not there is not an error.
	Delete(ctx context.Context, id ID) error
	// List gives the blobs whose ID starts with a byte, so all of them in 256 parts. One
	// can be there that Put never finished.
	List(ctx context.Context, first byte) ([]Ref, error)
	// Check tells whether the store can be written to now.
	Check(ctx context.Context) error
}

// Deferrer is a Store that can write a blob without waiting for the disk, for bytes that are safe
// elsewhere until SyncDeferred returns: in a file of the queue folder.
type Deferrer interface {
	// PutDeferred stores what is in the spool as Put does, without the sync. A blob that is there
	// already is read, and written again when its bytes are not whole: when the machine stopped
	// before a sync, the database can know a blob whose bytes did not reach the disk.
	PutDeferred(ctx context.Context, content *Spool) error
	// SyncDeferred makes what PutDeferred wrote before safe.
	SyncDeferred() error
}

// TxDeferrer is a Deferrer that keeps where its blobs are in the database of the messages: it
// leaves that to the transaction that adds the message, one commit instead of two.
type TxDeferrer interface {
	Deferrer
	// PlaceDeferred writes as PutDeferred does, and gives record, which puts the place of the blob
	// in the database in tx; nil when the blob had a place already.
	PlaceDeferred(ctx context.Context, content *Spool) (record func(ctx context.Context, tx *sql.Tx) error, err error)
}

// Batcher is a Store that looks up where blobs are: it does that for many at once, such as for all
// the messages of one FETCH.
type Batcher interface {
	Batch(ctx context.Context, ids []ID) (Batch, error)
}

// Batch opens the blobs it was made for. ErrNotFound means: not as the batch knew it, so open it
// from the Store.
type Batch interface {
	Open(ctx context.Context, id ID) (File, error)
	Close() error
}

// Placer is a Store that can give a blob its place before its bytes are safe. The database can
// commit the message then while they go to the disk, and the server answers when both are done:
// one wait for the disk instead of two.
type Placer interface {
	// Place makes the blob readable, and sync waits until it survives a power failure, as Put
	// does. After a power failure before sync returned, the blob can be there without all of its
	// bytes.
	Place(ctx context.Context, content *Spool) (sync func() error, err error)
	// Verify tells whether a blob is there with all of its bytes, and makes it safe when it is.
	Verify(ctx context.Context, id ID) (bool, error)
}
