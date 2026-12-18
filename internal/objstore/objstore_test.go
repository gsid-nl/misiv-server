// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package objstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The example of the documentation of S3: GET /test.txt with a range.
func TestSign(t *testing.T) {
	s, err := NewS3("https://examplebucket.s3.amazonaws.com", "examplebucket", "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	r.Header.Set("Range", "bytes=0-9")
	s.sign(r, emptyHash, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request," +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := r.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// fake is object storage in memory, as S3 or WarrenFS speaks it.
type fake struct {
	t       *testing.T
	s3      *S3
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path
	if f.s3 != nil {
		// The signature must be the one the client makes.
		got := r.Header.Get("Authorization")
		check := r.Clone(r.Context())
		stamp, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		check.Header.Del("Authorization")
		f.s3.sign(check, r.Header.Get("X-Amz-Content-Sha256"), stamp)
		if want := check.Header.Get("Authorization"); got != want || got == "" {
			http.Error(w, "signature", http.StatusForbidden)
			return
		}
		name = strings.TrimPrefix(name, "/bucket/")
	} else {
		if r.Header.Get("Authorization") != "Bearer token" {
			http.Error(w, "token", http.StatusUnauthorized)
			return
		}
		name = strings.TrimPrefix(name, "/v1/names/app/")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	data, there := f.objects[name]
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[name] = body
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"size": %d}`, len(body))
	case http.MethodGet, http.MethodHead:
		if !there {
			http.NotFound(w, r)
			return
		}
		if spec := r.Header.Get("Range"); spec != "" {
			var from, to int64
			fmt.Sscanf(spec, "bytes=%d-%d", &from, &to)
			if from >= int64(len(data)) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			to = min(to, int64(len(data))-1)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(data[from : to+1])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		if r.Method == http.MethodGet {
			w.Write(data)
		}
	case http.MethodDelete:
		delete(f.objects, name)
		w.WriteHeader(http.StatusNoContent)
	}
}

func stores(t *testing.T) map[string]Store {
	t.Helper()
	s3Fake := &fake{t: t, objects: map[string][]byte{}}
	s3Server := httptest.NewServer(s3Fake)
	t.Cleanup(s3Server.Close)
	s3, err := NewS3(s3Server.URL, "bucket", "", "key", "secret")
	if err != nil {
		t.Fatal(err)
	}
	s3Fake.s3 = s3
	warrenServer := httptest.NewServer(&fake{t: t, objects: map[string][]byte{}})
	t.Cleanup(warrenServer.Close)
	warren, err := NewWarrenFS(warrenServer.URL, "app", "token")
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]Store{"S3": s3, "WarrenFS": warren}
	// A real S3 too, when there is one to test with: endpoint, bucket, access key and secret.
	if real := strings.Fields(os.Getenv("MISIV_TEST_S3")); len(real) == 4 {
		s3, err := NewS3(real[0], real[1], "", real[2], real[3])
		if err != nil {
			t.Fatal(err)
		}
		resp, err := s3.do(context.Background(), http.MethodPut, "", nil, 0, emptyHash, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
			t.Fatalf("making bucket %s: %s", real[1], resp.Status)
		}
		stores["real S3"] = s3
	}
	return stores
}

func TestStores(t *testing.T) {
	ctx := context.Background()
	for kind, s := range stores(t) {
		t.Run(kind, func(t *testing.T) {
			data := bytes.Repeat([]byte("0123456789"), 100_000)
			name := "segments/0a/10/42.seg"
			if err := s.Put(ctx, name, bytes.NewReader(data), int64(len(data))); err != nil {
				t.Fatal(err)
			}
			if size, err := s.Size(ctx, name); err != nil || size != int64(len(data)) {
				t.Fatalf("size %d, %v", size, err)
			}
			p := make([]byte, 25)
			if n, err := s.ReadAt(ctx, name, p, 12); err != nil || n != 25 || !bytes.Equal(p, data[12:37]) {
				t.Errorf("read %d %q, %v", n, p[:n], err)
			}
			if n, err := s.ReadAt(ctx, name, p, int64(len(data))-5); !errors.Is(err, io.EOF) || n != 5 {
				t.Errorf("at the end: %d, %v", n, err)
			}
			r := NewReader(ctx, s, name)
			got, err := io.ReadAll(io.NewSectionReader(r, 0, int64(len(data))))
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("read all: %d bytes, %v", len(got), err)
			}
			small := make([]byte, 100)
			if n, err := r.ReadAt(small, blockSize-50); err != nil || n != 100 || !bytes.Equal(small, data[blockSize-50:blockSize+50]) {
				t.Errorf("across blocks: %d, %v", n, err)
			}
			if size, err := r.Size(); err != nil || size != int64(len(data)) {
				t.Errorf("reader size %d, %v", size, err)
			}
			// The header of a record and the record after it: one request.
			c := &counting{Store: s}
			r = NewReader(ctx, c, name)
			head, record := make([]byte, 52), make([]byte, 50_000)
			if _, err := r.ReadAt(head, 1000); err != nil {
				t.Fatal(err)
			}
			if n, err := r.ReadAt(record, 1052); err != nil || !bytes.Equal(record[:n], data[1052:1052+n]) || n != len(record) {
				t.Errorf("record: %d, %v", n, err)
			}
			if c.reads != 1 {
				t.Errorf("%d requests", c.reads)
			}
			if n, err := r.ReadAt(small, int64(len(data))-40); !errors.Is(err, io.EOF) || n != 40 || !bytes.Equal(small[:n], data[len(data)-40:]) {
				t.Errorf("small at the end: %d, %v", n, err)
			}
			if n, err := r.ReadAt(small, int64(len(data))-10); !errors.Is(err, io.EOF) || n != 10 || c.reads != 2 {
				t.Errorf("again at the end: %d, %v, %d requests", n, err, c.reads)
			}
			if err := s.Delete(ctx, name); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Size(ctx, name); !errors.Is(err, ErrNotFound) {
				t.Errorf("after delete: %v", err)
			}
			if err := s.Delete(ctx, name); err != nil {
				t.Errorf("delete twice: %v", err)
			}
		})
	}
}

type counting struct {
	Store
	reads int
}

func (c *counting) ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error) {
	c.reads++
	return c.Store.ReadAt(ctx, name, p, off)
}
