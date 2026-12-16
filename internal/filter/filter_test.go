// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package filter

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func serve(t *testing.T, password string, handler http.HandlerFunc) *Client {
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c, err := New(server.URL+"/rspamd/", password)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheck(t *testing.T) {
	reply := ""
	c := serve(t, "secret", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		for name, want := range map[string][]string{
			"Ip": {"192.0.2.1"}, "Hostname": {"unknown"}, "Helo": {"mail.example.org"}, "From": {"eve@example.org"}, "Rcpt": {"ada@example.com", "grace@example.com"},
			"Queue-Id": {"abc"}, "Password": {"secret"}, "Tls-Version": {"TLSv1.3"}, "Authentication-Results": {"mx; spf=pass; dkim=none"}, "Deliver-To": nil,
		} {
			if got := r.Header.Values(name); !slices.Equal(got, want) {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
		if r.Method != "POST" || r.URL.Path != "/rspamd/checkv2" || string(body) != "message" || r.ContentLength != 7 {
			t.Errorf("%s %s %q", r.Method, r.URL, body)
		}
		if reply == "" {
			w.WriteHeader(http.StatusForbidden)
		}
		io.WriteString(w, reply)
	})
	check := func() (Verdict, error) {
		return c.Check(t.Context(), Message{
			ID: "abc", IP: netip.MustParseAddr("192.0.2.1"), Name: "unknown", Helo: "mail.example.org", From: "eve@example.org",
			To: []string{"ada@example.com", "grace@example.com"}, TLS: "TLSv1.3", Results: "mx;\r\n\tspf=pass;\r\n\tdkim=none\r\n",
			Content: strings.NewReader("message"), Size: 7,
		})
	}
	for _, test := range []struct {
		reply string
		want  Verdict
	}{
		{`{"action": "no action", "score": -1.04, "messages": []}`, Verdict{Accept, "score -1.0", ""}},
		{`{"action": "greylist", "score": 4}`, Verdict{Accept, "score 4.0", ""}},
		{`{"action": "add header", "score": 7.25, "symbols": {"A": {"score": 1}, "B": {"score": 6}, "C": {"score": 0}, "D": {"score": -2}, "E": null}}`,
			Verdict{Junk, "score 7.2: B, A", ""}},
		{`{"action": "rewrite subject", "score": 8}`, Verdict{Junk, "score 8.0", ""}},
		{`{"action": "soft reject", "score": 0, "messages": {"smtp_message": "Try again\r\n250 later"}}`, Verdict{Defer, "score 0.0", "Try again250 later"}},
		{`{"action": "reject", "score": 20, "messages": {"smtp_message": "Gtube pattern"}}`, Verdict{Reject, "score 20.0", "Gtube pattern"}},
		{`{"action": "reject", "score": 20, "milter": {"reject": "quarantine"}}`, Verdict{Junk, "score 20.0", ""}},
	} {
		reply = test.reply
		if got, err := check(); err != nil || got != test.want {
			t.Errorf("%s: %+v (%v)", test.reply, got, err)
		}
	}
	for _, reply = range []string{"", "x", `{"error": "no such thing"}`, `{"action": "new one"}`} {
		if got, err := check(); err == nil {
			t.Errorf("%q gives %+v", reply, got)
		}
	}
}

func TestLearn(t *testing.T) {
	code, asked := 200, ""
	c := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = fmt.Sprintf("%s%q%q%s", r.URL.Path, r.Header.Values("Deliver-To"), r.Header.Values("Password"), body)
		w.WriteHeader(code)
	})
	for _, test := range []struct {
		code       int
		spam       bool
		asked      string
		fails, not bool
	}{
		{200, true, "/rspamd/learnspam[\"ada@example.com\"][]message", false, false},
		{208, false, "/rspamd/learnham[\"ada@example.com\"][]message", false, false},
		{400, false, "/rspamd/learnham[\"ada@example.com\"][]message", true, true},
		{503, false, "/rspamd/learnham[\"ada@example.com\"][]message", true, false},
		{403, false, "/rspamd/learnham[\"ada@example.com\"][]message", true, false},
	} {
		code = test.code
		err := c.Learn(t.Context(), "ada@example.com", test.spam, strings.NewReader("message"), 7)
		if (err != nil) != test.fails || errors.Is(err, ErrNotLearned) != test.not || asked != test.asked {
			t.Errorf("%d: %v, asked %s", test.code, err, asked)
		}
	}
	for _, address := range []string{"", "127.0.0.1:11334", "ftp://x", "http://"} {
		if _, err := New(address, ""); err == nil {
			t.Errorf("%q is accepted", address)
		}
	}
}
