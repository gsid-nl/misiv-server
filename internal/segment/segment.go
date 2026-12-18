// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package segment keeps blobs in segments: large files of one account, only ever written at their
// end, with the bytes compressed. docs/mailstore.md says why.
//
// A segment is a header, records one after the other, and once it is sealed a footer with the list
// of its records. A record says everything about itself (its kind, the SHA-256 of its bytes, a
// checksum), and does not depend on where it is, so it can be copied as it is.
package segment

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"sync"

	"github.com/klauspost/compress/zstd"

	"github.com/gsid-nl/misiv-server/internal/blob"
)

// Kind is what a record keeps.
type Kind uint8

// Kinds of records.
const (
	Message Kind = 1
	Upload  Kind = 2
)

// How the data of a record is kept.
const (
	compressNone   = 0
	compressZstd   = 1
	compressFrames = 2
)

const (
	fileMagic  = "MISIVSEG"
	endMagic   = "MISIVEND"
	version    = 1
	headerSize = 64
	// trailerSize is the end of a sealed segment: endMagic, the number of records, where the list
	// of them starts, and a CRC.
	trailerSize = 32
	// entrySize is a record in the list of a sealed segment: its offset and its ID.
	entrySize   = 8 + sha256.Size
	recordMagic = "MSR1"
	// RecordHeaderSize is the size of the header of a record.
	RecordHeaderSize = 52
	// frameSize is the size of the frames of a large blob, before compression.
	frameSize = 1 << 20
	// rawFrame marks a frame in the table that is kept as it is.
	rawFrame = 1 << 31
	// flagRemoved is set in the header of a record that was removed.
	flagRemoved = 1
	// flagsAt is where the flags are in the header of a record.
	flagsAt = 6
	// MaxSize is the largest blob a record can keep.
	MaxSize = 1<<32 - 1
	// HeaderSize is the size of the header of a segment: where its first record starts.
	HeaderSize = headerSize
)

// Errors of segments.
var (
	// ErrCorrupt: the bytes are not what was written.
	ErrCorrupt = errors.New("segment: corrupt")
	// ErrRemoved: the record is gone, its space was given back.
	ErrRemoved = errors.New("segment: record removed")
	// ErrSealed: the segment does not take records any more.
	ErrSealed = errors.New("segment: sealed")
	// ErrLocked: another Writer, maybe of another process, writes in the segment.
	ErrLocked = errors.New("segment: another writes in it")
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Location is where a record is in its segment.
type Location struct {
	// Offset of the record from the start of the file.
	Offset int64
	// Length of the whole record, with its header.
	Length int64
}

// End is where the next record starts.
func (l Location) End() int64 { return l.Offset + l.Length }

// Header is the header of a record.
type Header struct {
	Kind        Kind
	compression uint8
	flags       uint8
	// DataLength is the length of the data after the header.
	DataLength uint32
	// Size is the length of the blob.
	Size uint32
	crc  uint32
	ID   blob.ID
}

// Length is the length of the whole record.
func (h Header) Length() int64 { return RecordHeaderSize + int64(h.DataLength) }

func (h Header) bytes() []byte {
	b := make([]byte, RecordHeaderSize)
	copy(b, recordMagic)
	b[4] = byte(h.Kind)
	b[5] = h.compression
	b[6] = h.flags
	binary.LittleEndian.PutUint32(b[8:], h.DataLength)
	binary.LittleEndian.PutUint32(b[12:], h.Size)
	binary.LittleEndian.PutUint32(b[16:], h.crc)
	copy(b[20:], h.ID[:])
	return b
}

// Removed tells whether the record was removed: its header stays, so that the records after it
// can still be found, but its data can be a hole.
func (h Header) Removed() bool { return h.flags&flagRemoved != 0 }

// parseHeader reads the header of a record.
func parseHeader(b []byte) (Header, error) {
	if string(b[:4]) != recordMagic {
		return Header{}, fmt.Errorf("%w: no record here", ErrCorrupt)
	}
	h := Header{
		Kind:        Kind(b[4]),
		compression: b[5],
		flags:       b[6],
		DataLength:  binary.LittleEndian.Uint32(b[8:]),
		Size:        binary.LittleEndian.Uint32(b[12:]),
		crc:         binary.LittleEndian.Uint32(b[16:]),
	}
	copy(h.ID[:], b[20:])
	if h.compression > compressFrames || h.flags&^flagRemoved != 0 || b[7] != 0 {
		return Header{}, fmt.Errorf("%w: a record of a kind that is not known", ErrCorrupt)
	}
	return h, nil
}

// sum is the CRC of a record: of its data, and then of its header with the CRC 0.
func (h Header) sum(dataCRC uint32) uint32 {
	h.crc = 0
	return crc32.Update(dataCRC, castagnoli, h.bytes())
}

func frames(size int64) int { return int((size + frameSize - 1) / frameSize) }

// fileHeader is the start of a segment: its magic, version, ID and account.
func fileHeader(id, account uint64, created int64) []byte {
	b := make([]byte, headerSize)
	copy(b, fileMagic)
	binary.LittleEndian.PutUint16(b[8:], version)
	binary.LittleEndian.PutUint64(b[16:], id)
	binary.LittleEndian.PutUint64(b[24:], account)
	binary.LittleEndian.PutUint64(b[32:], uint64(created))
	binary.LittleEndian.PutUint32(b[60:], crc32.Checksum(b[:60], castagnoli))
	return b
}

// Info is what the header of a segment says.
type Info struct {
	ID, Account uint64
	// Created is in Unix nanoseconds.
	Created int64
}

func parseFileHeader(b []byte) (Info, error) {
	if string(b[:8]) != fileMagic {
		return Info{}, fmt.Errorf("%w: not a segment", ErrCorrupt)
	}
	if crc32.Checksum(b[:60], castagnoli) != binary.LittleEndian.Uint32(b[60:]) {
		return Info{}, fmt.Errorf("%w: the header of the segment", ErrCorrupt)
	}
	if v := binary.LittleEndian.Uint16(b[8:]); v != version {
		return Info{}, fmt.Errorf("segment: version %d, this server knows %d", v, version)
	}
	return Info{
		ID:      binary.LittleEndian.Uint64(b[16:]),
		Account: binary.LittleEndian.Uint64(b[24:]),
		Created: int64(binary.LittleEndian.Uint64(b[32:])),
	}, nil
}

var (
	codecs      sync.Once
	encoder     *zstd.Encoder
	decoder     *zstd.Decoder
	errCodecs   error
	compression = zstd.SpeedDefault
)

// zstdCodecs gives the encoder and decoder all segments share. Both work for many goroutines at a
// time.
func zstdCodecs() (*zstd.Encoder, *zstd.Decoder, error) {
	codecs.Do(func() {
		encoder, errCodecs = zstd.NewWriter(nil, zstd.WithEncoderLevel(compression), zstd.WithWindowSize(frameSize),
			zstd.WithLowerEncoderMem(true))
		if errCodecs == nil {
			decoder, errCodecs = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecoderLowmem(true),
				zstd.WithDecoderMaxWindow(frameSize), zstd.WithDecoderMaxMemory(frameSize))
		}
	})
	return encoder, decoder, errCodecs
}
