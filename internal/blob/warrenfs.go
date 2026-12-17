// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// WarrenFS is a Store in WarrenFS, over its names API: <bucket>/ab/abcd... for every blob. The
// bucket is the name of the app the token is for. WarrenFS has a file on its disks before it
// answers a PUT, so Put keeps the promise of Store.
type WarrenFS struct {
	base   *url.URL
	bucket string
	token  string
	client *http.Client
}

// NewWarrenFS uses the WarrenFS at base, such as http://127.0.0.1:7480, with the token of the
// app bucket.
func NewWarrenFS(base, bucket, token string) (*WarrenFS, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("the address of WarrenFS is not http(s)://host:port: %q", base)
	}
	if bucket == "" || strings.Contains(bucket, "/") || token == "" {
		return nil, errors.New("WarrenFS needs a bucket and the token of its app")
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "/"), ""
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Every connection goes to the same server, and many of them at once.
	transport.MaxIdleConns, transport.MaxIdleConnsPerHost = 256, 256
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	// A server that hangs: the callers have no deadline most of the time.
	transport.ResponseHeaderTimeout = warrenTimeout
	return &WarrenFS{base: u, bucket: bucket, token: token, client: &http.Client{Transport: transport}}, nil
}

// warrenTimeout is how long WarrenFS has to answer a request.
const warrenTimeout = time.Minute

func (w *WarrenFS) url(name, query string) string {
	u := *w.base
	u.Path += "/v1/names/" + w.bucket + "/" + name
	u.RawQuery = query
	return u.String()
}

func (w *WarrenFS) path(id ID) string {
	name := id.String()
	return name[:2] + "/" + name
}

func (w *WarrenFS) do(ctx context.Context, method, target string, body io.Reader, size int64, header http.Header) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.ContentLength = size
		if size == 0 {
			r.Body = http.NoBody
		}
	}
	for name, values := range header {
		r.Header[name] = values
	}
	r.Header.Set("Authorization", "Bearer "+w.token)
	return w.client.Do(r)
}

// warrenError reads the answer of a request that failed.
func warrenError(what string, resp *http.Response) error {
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	return fmt.Errorf("WarrenFS %s: %s: %s", what, resp.Status, strings.TrimSpace(string(text)))
}

// warrenEntry is what WarrenFS tells about a name.
type warrenEntry struct {
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Put sends the blob. One that is there already is written again: the same bytes under the same
// name.
func (w *WarrenFS) Put(ctx context.Context, content *Spool) error {
	ref, err := content.Ref()
	if err != nil {
		return err
	}
	return w.put(ctx, ref, content.Reader())
}

func (w *WarrenFS) put(ctx context.Context, ref Ref, body io.Reader) error {
	resp, err := w.do(ctx, http.MethodPut, w.url(w.path(ref.ID), ""), body, ref.Size,
		http.Header{"Content-Type": {"message/rfc822"}})
	if err != nil {
		return fmt.Errorf("WarrenFS put %s: %w", ref.ID, err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return warrenError("put "+ref.ID.String(), resp)
	}
	defer resp.Body.Close()
	var e warrenEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e); err != nil {
		return fmt.Errorf("WarrenFS put %s: %w", ref.ID, err)
	}
	if e.SHA256 != ref.ID.String() || e.Size != ref.Size {
		return fmt.Errorf("WarrenFS put %s: %w: it has %s of %d bytes", ref.ID, ErrCorrupt, e.SHA256, e.Size)
	}
	return nil
}

// warrenAtOnce is how many blobs PutAll sends at one time.
const warrenAtOnce = 16

// PutAll sends the blobs, several at once.
func (w *WarrenFS) PutAll(ctx context.Context, blobs []Blob) error {
	var (
		mu    sync.Mutex
		first error
		wg    sync.WaitGroup
		slots = make(chan struct{}, warrenAtOnce)
	)
	for _, b := range blobs {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			err := group.Try(func() error {
				return w.put(ctx, Ref{b.ID, int64(len(b.Data))}, bytes.NewReader(b.Data))
			})
			mu.Lock()
			if first == nil {
				first = err
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	return first
}

// warrenChunk is how much of a blob one request reads: all of most messages.
const warrenChunk = 1 << 20

// Open reads the first part of the blob, and the rest when it is asked for.
func (w *WarrenFS) Open(ctx context.Context, id ID) (File, error) {
	f := &warrenFile{w: w, ctx: context.WithoutCancel(ctx), target: w.url(w.path(id), "")}
	data, size, err := f.get(ctx, 0, warrenChunk)
	if err != nil {
		return nil, err
	}
	f.size, f.chunk = size, data
	return f, nil
}

// warrenFile is a blob in WarrenFS that is open. It keeps the part it read last.
type warrenFile struct {
	w      *WarrenFS
	ctx    context.Context
	target string
	size   int64
	offset int64

	mu    sync.Mutex
	start int64
	chunk []byte
}

// get reads up to n bytes from at, and tells the size of the blob.
func (f *warrenFile) get(ctx context.Context, at, n int64) ([]byte, int64, error) {
	resp, err := f.w.do(ctx, http.MethodGet, f.target, nil, 0,
		http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", at, at+n-1)}})
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		size, ok := rangeSize(resp.Header.Get("Content-Range"))
		if !ok {
			return nil, 0, fmt.Errorf("WarrenFS: a range without the size: %q", resp.Header.Get("Content-Range"))
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, n))
		return data, size, err
	case http.StatusOK:
		// The whole blob: the server reads no ranges, or it is empty.
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, 0, err
		}
		size := int64(len(data))
		if at >= size {
			return nil, size, nil
		}
		return data[at:min(size, at+n)], size, nil
	case http.StatusRequestedRangeNotSatisfiable:
		size, _ := rangeSize(resp.Header.Get("Content-Range"))
		return nil, size, nil
	case http.StatusNotFound:
		return nil, 0, ErrNotFound
	}
	return nil, 0, warrenError("get", resp)
}

// rangeSize reads the size in "bytes 0-99/1234" or "bytes */1234".
func rangeSize(header string) (int64, bool) {
	_, total, ok := strings.Cut(header, "/")
	if !ok {
		return 0, false
	}
	size, err := strconv.ParseInt(total, 10, 64)
	return size, err == nil && size >= 0
}

func (f *warrenFile) ReadAt(p []byte, at int64) (int, error) {
	if at < 0 {
		return 0, errors.New("WarrenFS: read before the start")
	}
	n := 0
	for n < len(p) && at < f.size {
		f.mu.Lock()
		if at < f.start || at >= f.start+int64(len(f.chunk)) {
			want := max(int64(len(p)-n), warrenChunk)
			ctx, cancel := context.WithTimeout(f.ctx, warrenTimeout)
			data, _, err := f.get(ctx, at, min(want, f.size-at))
			cancel()
			if err == nil && len(data) == 0 {
				err = io.ErrUnexpectedEOF
			}
			if err != nil {
				f.mu.Unlock()
				return n, err
			}
			f.start, f.chunk = at, data
		}
		c := copy(p[n:], f.chunk[at-f.start:])
		f.mu.Unlock()
		n += c
		at += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *warrenFile) Read(p []byte) (int, error) {
	if f.offset >= f.size {
		return 0, io.EOF
	}
	n, err := f.ReadAt(p[:min(int64(len(p)), f.size-f.offset)], f.offset)
	f.offset += int64(n)
	return n, err
}

func (f *warrenFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		offset += f.size
	}
	if offset < 0 {
		return 0, errors.New("WarrenFS: seek before the start")
	}
	f.offset = offset
	return offset, nil
}

func (f *warrenFile) Close() error { return nil }

// Delete removes the name, and WarrenFS its file.
func (w *WarrenFS) Delete(ctx context.Context, id ID) error {
	resp, err := w.do(ctx, http.MethodDelete, w.url(w.path(id), ""), nil, 0, nil)
	if err != nil {
		return fmt.Errorf("WarrenFS delete %s: %w", id, err)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode/100 == 2 {
		resp.Body.Close()
		return nil
	}
	return warrenError("delete "+id.String(), resp)
}

// warrenPage is how many names one request lists.
var warrenPage = 1000

// List lists the folder of the first byte, page by page.
func (w *WarrenFS) List(ctx context.Context, first byte) ([]Ref, error) {
	dir := fmt.Sprintf("%02x", first)
	var list []Ref
	after := ""
	for {
		query := url.Values{"limit": {strconv.Itoa(warrenPage)}}
		if after != "" {
			query.Set("after", after)
		}
		resp, err := w.do(ctx, http.MethodGet, w.url(dir, "list&"+query.Encode()), nil, 0, nil)
		if err != nil {
			return nil, fmt.Errorf("WarrenFS list %s: %w", dir, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			return list, nil
		}
		if resp.StatusCode != http.StatusOK {
			return nil, warrenError("list "+dir, resp)
		}
		var entries []warrenEntry
		err = json.NewDecoder(resp.Body).Decode(&entries)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("WarrenFS list %s: %w", dir, err)
		}
		for _, e := range entries {
			name := e.Path[strings.LastIndexByte(e.Path, '/')+1:]
			if id, err := ParseID(name); err == nil && !e.Dir {
				list = append(list, Ref{id, e.Size})
			}
			after = name
		}
		if len(entries) < warrenPage {
			return list, nil
		}
	}
}

// Check asks WarrenFS whether it is well.
func (w *WarrenFS) Check(ctx context.Context) error {
	u := *w.base
	u.Path += "/healthz"
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := w.client.Do(r)
	if err != nil {
		return fmt.Errorf("WarrenFS: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return warrenError("health", resp)
	}
	resp.Body.Close()
	return nil
}
