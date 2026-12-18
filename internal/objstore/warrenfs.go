// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package objstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// WarrenFS is a bucket of WarrenFS, over its names API: /v1/names/<bucket>/<name>. The bucket is
// the name of the app the token is for. WarrenFS has a file on its disks before it answers a PUT.
type WarrenFS struct {
	base   *url.URL
	bucket string
	token  string
	client *http.Client
}

// NewWarrenFS uses the WarrenFS at base, such as http://127.0.0.1:7480, with the token of the app
// bucket.
func NewWarrenFS(base, bucket, token string) (*WarrenFS, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("the address of WarrenFS is not http(s)://host:port: %q", base)
	}
	if bucket == "" || strings.Contains(bucket, "/") || token == "" {
		return nil, errors.New("WarrenFS needs a bucket and the token of its app")
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "/"), ""
	return &WarrenFS{base: u, bucket: bucket, token: token, client: newClient()}, nil
}

func (w *WarrenFS) do(ctx context.Context, method, name string, body io.Reader, size int64, header http.Header) (*http.Response, error) {
	u := *w.base
	u.Path += "/v1/names/" + w.bucket + "/" + name
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.ContentLength = size
		if size == 0 {
			r.Body = http.NoBody
		}
	}
	for k, v := range header {
		r.Header[k] = v
	}
	r.Header.Set("Authorization", "Bearer "+w.token)
	return w.client.Do(r)
}

// Put sends an object, and checks that WarrenFS has all of it.
func (w *WarrenFS) Put(ctx context.Context, name string, body io.Reader, size int64) error {
	resp, err := w.do(ctx, http.MethodPut, name, body, size, http.Header{"Content-Type": {"application/octet-stream"}})
	if err != nil {
		return fmt.Errorf("WarrenFS put %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return failed("WarrenFS put "+name, resp)
	}
	defer resp.Body.Close()
	var e struct {
		Size int64 `json:"size"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e); err != nil {
		return fmt.Errorf("WarrenFS put %s: %w", name, err)
	}
	if e.Size != size {
		return fmt.Errorf("WarrenFS put %s: it has %d bytes of %d", name, e.Size, size)
	}
	return nil
}

// ReadAt reads a range of an object.
func (w *WarrenFS) ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	resp, err := w.do(ctx, http.MethodGet, name, nil, 0, http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", off, off+int64(len(p))-1)}})
	if err != nil {
		return 0, fmt.Errorf("WarrenFS get %s: %w", name, err)
	}
	return readRange("WarrenFS get "+name, resp, p)
}

// Size gives the size of an object, from the first byte of it.
func (w *WarrenFS) Size(ctx context.Context, name string) (int64, error) {
	resp, err := w.do(ctx, http.MethodGet, name, nil, 0, http.Header{"Range": {"bytes=0-0"}})
	if err != nil {
		return 0, fmt.Errorf("WarrenFS get %s: %w", name, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent, http.StatusRequestedRangeNotSatisfiable:
		if size, ok := rangeSize(resp.Header.Get("Content-Range")); ok {
			return size, nil
		}
		return 0, fmt.Errorf("WarrenFS get %s: a range without the size: %q", name, resp.Header.Get("Content-Range"))
	case http.StatusOK:
		return resp.ContentLength, nil
	default:
		return 0, failed("WarrenFS get "+name, resp)
	}
}

// Delete removes an object.
func (w *WarrenFS) Delete(ctx context.Context, name string) error {
	resp, err := w.do(ctx, http.MethodDelete, name, nil, 0, nil)
	if err != nil {
		return fmt.Errorf("WarrenFS delete %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return failed("WarrenFS delete "+name, resp)
	}
	resp.Body.Close()
	return nil
}
