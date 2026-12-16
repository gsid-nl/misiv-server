// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// An ID is a letter for what it is of, because some clients cannot have one that starts with
// a digit, and the number in the database.
const (
	accountPrefix    = 'a'
	mailboxPrefix    = 'f'
	emailPrefix      = 'm'
	threadPrefix     = 't'
	identityPrefix   = 'i'
	submissionPrefix = 's'
	devicePrefix     = 'd' // a push subscription
	// The ID of a blob is this and its SHA-256. A part of a message is a blob as well: then
	// it is partPrefix, the SHA-256 of the message, where the part starts and ends in it, and
	// the letter of its encoding.
	blobPrefix = 'b'
	partPrefix = 'p'
)

func formatID(prefix byte, id uint64) string {
	return string(strconv.AppendUint([]byte{prefix}, id, 10))
}

func formatIDs(prefix byte, ids []uint64) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = formatID(prefix, id)
	}
	return out
}

// parseID gives ok false for what formatID cannot have made.
func parseID(prefix byte, s string) (id uint64, ok bool) {
	if len(s) < 2 || s[0] != prefix {
		return 0, false
	}
	id, err := strconv.ParseUint(s[1:], 10, 64)
	return id, err == nil && formatID(prefix, id) == s
}

// encodings are the Content-Transfer-Encodings that have to be undone.
var encodings = map[byte]string{'n': "", 'b': "base64", 'q': "quoted-printable"}

// blobRef is a blob, or the bytes of a part in one.
type blobRef struct {
	id         blob.ID
	part       bool
	start, end int64
	encoding   byte
}

func (b blobRef) String() string {
	if !b.part {
		return string(blobPrefix) + b.id.String()
	}
	return fmt.Sprintf("%c%s-%d-%d-%c", partPrefix, b.id, b.start, b.end, b.encoding)
}

func parseBlobID(s string) (blobRef, bool) {
	if s == "" {
		return blobRef{}, false
	}
	var b blobRef
	var err error
	if s[0] == blobPrefix {
		b.id, err = blob.ParseID(s[1:])
		return b, err == nil
	}
	parts := strings.Split(s[1:], "-")
	if s[0] != partPrefix || len(parts) != 4 || len(parts[3]) != 1 {
		return blobRef{}, false
	}
	if b.id, err = blob.ParseID(parts[0]); err != nil {
		return blobRef{}, false
	}
	b.part, b.encoding = true, parts[3][0]
	var errStart, errEnd error
	b.start, errStart = strconv.ParseInt(parts[1], 10, 64)
	b.end, errEnd = strconv.ParseInt(parts[2], 10, 64)
	_, known := encodings[b.encoding]
	return b, errStart == nil && errEnd == nil && known && b.start >= 0 && b.end >= b.start
}

// partBlob gives the blob of a part of the message in a blob.
func partBlob(in blobRef, p *message.Part) blobRef {
	b := blobRef{id: in.id, part: true, start: in.start + p.Start, end: in.start + p.End, encoding: 'n'}
	for letter, name := range encodings {
		if name != "" && name == p.Encoding {
			b.encoding = letter
		}
	}
	return b
}

// content is an open blobRef.
type content struct {
	// Reader gives the bytes, decoded. It can seek when the size is known.
	io.Reader
	// size is -1 when it is not known.
	size int64
	file blob.File
}

func (c *content) Close() error { return c.file.Close() }

// openBlob opens a blob for an account, or returns store.ErrNotFound.
func (h *Handler) openBlob(ctx context.Context, account uint64, ref blobRef) (*content, error) {
	file, err := h.Store.OpenBlob(ctx, account, ref.id)
	if err != nil {
		return nil, err
	}
	return openContent(file, ref)
}

func openContent(file blob.File, ref blobRef) (*content, error) {
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	start, end := int64(0), size
	if ref.part {
		if ref.end > size {
			return nil, errors.Join(store.ErrNotFound, file.Close())
		}
		start, end = ref.start, ref.end
	}
	section := io.NewSectionReader(file, start, end-start)
	if encoding := encodings[ref.encoding]; encoding != "" {
		return &content{Reader: message.Decode(section, encoding), size: -1, file: file}, nil
	}
	return &content{Reader: section, size: end - start, file: file}, nil
}
