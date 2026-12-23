// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package rdap

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestRegistered(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/dns.json":
			fmt.Fprintf(w, `{"version":"1.0","services":[[["top","xyz"],["http://plain.example/","%[1]s/top/"]],[["example"],["%[1]s/example"]],[["nordap"],["http://only.example/"]]]}`, server.URL)
		case "/top/domain/spam.top":
			fmt.Fprint(w, `{"objectClassName":"domain","events":[{"eventAction":"expiration","eventDate":"2027-03-24T09:44:09.0Z"},{"eventAction":"registration","eventDate":"2026-03-24T09:44:09.0Z"}]}`)
		case "/example/domain/old.example":
			fmt.Fprint(w, `{"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}]}`)
		case "/example/domain/broken.example":
			http.Error(w, "busy", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	c := &Client{HTTP: server.Client(), List: server.URL + "/dns.json", now: func() time.Time { return now }}
	for _, test := range []struct{ domain, want string }{
		{"spam.top", "2026-03-24T09:44:09Z"},
		{"SPAM.top.", "2026-03-24T09:44:09Z"},
		{"old.example", "1995-08-14T04:00:00Z"},
		{"broken.example", ""},
		{"gone.example", ""},
		// Without a server of https, or without one at all, nothing is asked.
		{"x.nordap", ""},
		{"x.nl", ""},
		{"localhost", ""},
	} {
		got := ""
		if at := c.Registered(t.Context(), test.domain); !at.IsZero() {
			got = at.UTC().Format(time.RFC3339)
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", test.domain, got, test.want)
		}
	}
	mu.Lock()
	if asked["/dns.json"] != 1 || asked["/top/domain/spam.top"] != 1 || asked["/example/domain/broken.example"] != 1 {
		t.Errorf("asked %v", asked)
	}
	mu.Unlock()

	// What is not known is asked again after an hour, and what is known after a week.
	now = now.Add(2 * time.Hour)
	c.Registered(t.Context(), "spam.top")
	c.Registered(t.Context(), "broken.example")
	now = now.Add(8 * 24 * time.Hour)
	c.Registered(t.Context(), "spam.top")
	mu.Lock()
	if asked["/dns.json"] != 2 || asked["/top/domain/spam.top"] != 2 || asked["/example/domain/broken.example"] != 2 {
		t.Errorf("asked %v", asked)
	}
	mu.Unlock()
}

// Without the list of IANA nothing is known, and it is not asked again at once.
func TestNoList(t *testing.T) {
	asked := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	c := &Client{HTTP: server.Client(), List: server.URL + "/dns.json"}
	for _, d := range []string{"a.top", "b.top", "c.top"} {
		if got := c.Registered(t.Context(), d); !got.IsZero() {
			t.Errorf("%s: %v", d, got)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}
