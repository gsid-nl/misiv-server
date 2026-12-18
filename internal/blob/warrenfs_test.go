// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeWarrenFS is the part of the names API of WarrenFS that the store uses, in memory.
type fakeWarrenFS struct {
	mu    sync.Mutex
	files map[string][]byte
	gets  atomic.Int64
}

func (f *fakeWarrenFS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		return
	}
	if r.Header.Get("Authorization") != "Bearer secret" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/v1/names/misiv/")
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil || int64(len(data)) != r.ContentLength {
			http.Error(w, "short", http.StatusBadRequest)
			return
		}
		f.files[name] = data
		sum := sha256.Sum256(data)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(warrenEntry{Path: "misiv/" + name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
	case http.MethodDelete:
		if _, ok := f.files[name]; !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		delete(f.files, name)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		if q := r.URL.Query(); q.Has("list") {
			limit, _ := strconv.Atoi(q.Get("limit"))
			list := []warrenEntry{}
			var all []string
			for n := range f.files {
				if strings.HasPrefix(n, name+"/") && n[len(name)+1:] > q.Get("after") {
					all = append(all, n)
				}
			}
			slices.Sort(all)
			for _, n := range all[:min(len(all), limit)] {
				list = append(list, warrenEntry{Path: "misiv/" + n, Size: int64(len(f.files[n]))})
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		data, ok := f.files[name]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		f.gets.Add(1)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
	}
}

func newFakeWarrenFS(t *testing.T) (*WarrenFS, *fakeWarrenFS) {
	t.Helper()
	fake := &fakeWarrenFS{files: map[string][]byte{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	w, err := NewWarrenFS(server.URL+"/", "misiv", "secret")
	if err != nil {
		t.Fatal(err)
	}
	return w, fake
}

func TestWarrenFS(t *testing.T) {
	w, fake := newFakeWarrenFS(t)
	testRemoteStore(t, w)
	if len(fake.files) != 0 {
		t.Errorf("%d files are left", len(fake.files))
	}
	if _, err := NewWarrenFS("ftp://x", "misiv", "secret"); err == nil {
		t.Error("ftp is fine")
	}
	if _, err := NewWarrenFS("http://x", "", "secret"); err == nil {
		t.Error("no bucket is fine")
	}
	bad, _ := NewWarrenFS(w.base.String(), "misiv", "wrong")
	if err := bad.Put(context.Background(), spoolOf(t, t.TempDir(), []byte("x"))); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("with a wrong token: %v", err)
	}
}

// A small blob takes one request, a large one is read in parts.
func TestWarrenFSOpen(t *testing.T) {
	w, fake := newFakeWarrenFS(t)
	ctx, dir := context.Background(), t.TempDir()
	small := []byte("Subject: hello\r\n\r\nhello\r\n")
	large := make([]byte, 2*warrenChunk+123)
	rand.Read(large)
	for _, body := range [][]byte{small, large} {
		if err := w.Put(ctx, spoolOf(t, dir, body)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := w.Open(ctx, ID(sha256.Sum256(small)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, small) || fake.gets.Load() != 1 {
		t.Errorf("small: %q, %v, %d requests", got, err, fake.gets.Load())
	}
	f, err = w.Open(ctx, ID(sha256.Sum256(large)))
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 1000)
	if n, err := f.ReadAt(part, warrenChunk-500); err != nil || n != 1000 || !bytes.Equal(part, large[warrenChunk-500:warrenChunk+500]) {
		t.Errorf("across the first part: %d, %v", n, err)
	}
	if n, err := f.ReadAt(part, int64(len(large))-10); !errors.Is(err, io.EOF) || n != 10 || !bytes.Equal(part[:n], large[len(large)-10:]) {
		t.Errorf("at the end: %d, %v", n, err)
	}
	if end, err := f.Seek(0, io.SeekEnd); err != nil || end != int64(len(large)) {
		t.Errorf("seek: %d, %v", end, err)
	}
	f.Seek(0, io.SeekStart)
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, large) {
		t.Errorf("large: %d bytes, %v", len(got), err)
	}
	f.Close()
	// More than a page in one folder.
	defer func(page int) { warrenPage = page }(warrenPage)
	warrenPage = 3
	// The blobs above count too when their hash starts the same.
	var want []Ref
	for _, body := range [][]byte{small, large} {
		if id := ID(sha256.Sum256(body)); id[0] == 0x42 {
			want = append(want, Ref{id, int64(len(body))})
		}
	}
	for i, put := 0, 0; put < 7; i++ {
		body := []byte(strconv.Itoa(i))
		if id := ID(sha256.Sum256(body)); id[0] == 0x42 {
			if err := w.Put(ctx, spoolOf(t, dir, body)); err != nil {
				t.Fatal(err)
			}
			want = append(want, Ref{id, int64(len(body))})
			put++
		}
	}
	got, err := w.List(ctx, 0x42)
	slices.SortFunc(want, func(a, b Ref) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("list: %v, %v", got, err)
	}
}

// TestWarrenFSServer runs against a real WarrenFS:
// MISIV_TEST_WARRENFS=http://127.0.0.1:7480,bucket,token.
func TestWarrenFSServer(t *testing.T) {
	parts := strings.Split(os.Getenv("MISIV_TEST_WARRENFS"), ",")
	if len(parts) != 3 {
		t.Skip("MISIV_TEST_WARRENFS is not set")
	}
	w, err := NewWarrenFS(parts[0], parts[1], parts[2])
	if err != nil {
		t.Fatal(err)
	}
	testRemoteStore(t, w)
}

func testRemoteStore(t *testing.T, st Store) {
	ctx, dir := context.Background(), t.TempDir()
	body := []byte("Subject: hello " + time.Now().String() + "\r\n\r\nhello\r\n")
	id := ID(sha256.Sum256(body))
	if _, err := st.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before Put: %v", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := st.Put(ctx, spoolOf(t, dir, body)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	f, err := st.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 5)
	if _, err := f.ReadAt(part, 9); err != nil || string(part) != "hello" {
		t.Errorf("a part: %q, %v", part, err)
	}
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, body) {
		t.Errorf("got %q, %v", got, err)
	}
	f.Close()
	list, err := st.List(ctx, id[0])
	if err != nil || !slices.Contains(list, Ref{id, int64(len(body))}) {
		t.Errorf("list: %v, %v", list, err)
	}
	var many []Blob
	for i := range 40 {
		data := []byte("small " + strconv.Itoa(i) + " " + time.Now().String())
		many = append(many, Blob{ID(sha256.Sum256(data)), data})
	}
	if err := st.PutAll(ctx, many); err != nil {
		t.Fatal(err)
	}
	for _, b := range append(many, Blob{id, body}) {
		f, err := st.Open(ctx, b.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, b.Data) {
			t.Errorf("%s: %q, %v", b.ID, got, err)
		}
		f.Close()
		for range 2 {
			if err := st.Delete(ctx, b.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := st.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete: %v", err)
	}
	if err := st.Check(ctx); err != nil {
		t.Error(err)
	}
}
