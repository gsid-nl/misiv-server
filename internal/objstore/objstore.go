// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package objstore keeps objects in object storage: S3, or what speaks its API (MinIO, RustFS,
// the object storage of Hetzner and others), or WarrenFS. Sealed segments go there, see
// internal/segstore.
package objstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store is a place for objects.
type Store interface {
	// Put stores an object of size bytes. It is safe when Put returns. One that is there is
	// replaced.
	Put(ctx context.Context, name string, body io.Reader, size int64) error
	// ReadAt reads len(p) bytes of an object at off, as io.ReaderAt does.
	ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error)
	// Size gives the size of an object.
	Size(ctx context.Context, name string) (int64, error)
	// Delete removes an object; one that is not there is no error.
	Delete(ctx context.Context, name string) error
}

// ErrNotFound: there is no object with that name.
var ErrNotFound = errors.New("no such object")

// timeout is how long object storage has to answer a request.
const timeout = time.Minute

func newClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns, transport.MaxIdleConnsPerHost = 64, 64
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.ResponseHeaderTimeout = timeout
	return &http.Client{Transport: transport}
}

// failed reads the answer of a request that failed.
func failed(what string, resp *http.Response) error {
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	}
	return fmt.Errorf("%s: %s: %s", what, resp.Status, strings.TrimSpace(string(text)))
}

// readRange reads the answer of a GET with a Range into p.
func readRange(what string, resp *http.Response, p []byte) (int, error) {
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent, http.StatusOK:
	case http.StatusRequestedRangeNotSatisfiable:
		return 0, io.EOF
	default:
		return 0, failed(what, resp)
	}
	n, err := io.ReadFull(resp.Body, p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.EOF
	}
	return n, err
}

// rangeSize reads the size in "bytes 0-99/1234" or "bytes */1234".
func rangeSize(header string) (int64, bool) {
	_, total, ok := strings.Cut(header, "/")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(total, 10, 64)
	return n, err == nil
}

// Reader reads an object as an io.ReaderAt. A small read fetches a block from where it starts, and
// the reader keeps a few of those: the header of a record and the record after it mostly take one
// request. It reads with the context it was made with.
type Reader struct {
	ctx   context.Context
	store Store
	name  string

	mu     sync.Mutex
	size   int64
	blocks []block
}

type block struct {
	at   int64
	data []byte
	used time.Time
}

const (
	blockSize = 256 << 10
	keep      = 8
)

// NewReader reads the object name.
func NewReader(ctx context.Context, s Store, name string) *Reader {
	return &Reader{ctx: ctx, store: s, name: name, size: -1}
}

// Size gives the size of the object.
func (r *Reader) Size() (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size < 0 {
		size, err := r.store.Size(r.ctx, r.name)
		if err != nil {
			return 0, err
		}
		r.size = size
	}
	return r.size, nil
}

// Close forgets the blocks.
func (r *Reader) Close() error {
	r.mu.Lock()
	r.blocks = nil
	r.mu.Unlock()
	return nil
}

// ReadAt reads at off: a large part at once, a small one from the blocks.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) >= blockSize {
		return r.store.ReadAt(r.ctx, r.name, p, off)
	}
	n := 0
	for n < len(p) {
		b, err := r.block(off + int64(n))
		if err != nil {
			return n, err
		}
		from := off + int64(n) - b.at
		if from >= int64(len(b.data)) {
			return n, io.EOF
		}
		n += copy(p[n:], b.data[from:])
	}
	return n, nil
}

// block gives a block with the byte at at, or one that ends the object before it.
func (r *Reader) block(at int64) (block, error) {
	r.mu.Lock()
	for i, b := range r.blocks {
		end := b.at + int64(len(b.data))
		if b.at <= at && (at < end || len(b.data) < blockSize) {
			r.blocks[i].used = time.Now()
			r.mu.Unlock()
			return b, nil
		}
	}
	r.mu.Unlock()
	data := make([]byte, blockSize)
	n, err := r.store.ReadAt(r.ctx, r.name, data, at)
	if err != nil && !errors.Is(err, io.EOF) {
		return block{}, err
	}
	b := block{at, data[:n], time.Now()}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.blocks) >= keep {
		oldest := 0
		for i := range r.blocks {
			if r.blocks[i].used.Before(r.blocks[oldest].used) {
				oldest = i
			}
		}
		r.blocks = append(r.blocks[:oldest], r.blocks[oldest+1:]...)
	}
	r.blocks = append(r.blocks, b)
	return b, nil
}
