// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

type fixture struct {
	t      *testing.T
	store  *store.Store
	url    string
	key    string
	log    *bytes.Buffer
	queue  early
	folder *queuedir.Dir
	// scanned is the last message to scan.
	scanned smtpin.ScanRequest
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, nil)
}

// newFixtureWith is newFixture for a server with a directory that has what has says.
func newFixtureWith(t *testing.T, has *store.DirectoryHas) *fixture {
	t.Helper()
	database := testdb.New(t)
	disk := testblobs.New(t, database, t.TempDir())
	var err error
	f := &fixture{t: t, store: store.New(database, disk, changes.NewHub()), log: &bytes.Buffer{}}
	if f.key, err = f.store.AddAPIKey(t.Context(), "panel"); err != nil {
		t.Fatal(err)
	}
	if f.folder, err = queuedir.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { f.folder.Close() })
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scan := func(_ context.Context, r smtpin.ScanRequest) (smtpin.ScanResult, error) {
		f.scanned = r
		if r.To == "nobody@example.com" {
			return smtpin.ScanResult{}, smtpin.ErrNotHere
		}
		score := 0.5
		return smtpin.ScanResult{Outcome: "junk", Reasons: []string{"blocklist junk.example"}, Author: "ada@example.org",
			Servers: []blocklist.Listing{{List: "junk.example"}}, Shared: store.FilterScore{Limit: 0.99, Spam: 3, Ham: 4}, Own: &score}, nil
	}
	server := httptest.NewServer(New(Options{
		Store: f.store, Hostname: "mx.example.net", Version: "1.2", Sends: true, Queue: &f.queue, Folder: f.folder, Directory: has,
		Scan: scan, Spooler: spooler, Log: slog.New(slog.NewTextHandler(f.log, nil)),
		Spam: func() SpamSettings {
			return SpamSettings{Blocklists: []string{"zen.example"}, Attachments: "refuse", NewDomainDays: 7, RecipientsPerHour: 200, MaxMessageBytes: 1 << 20}
		},
	}))
	t.Cleanup(server.Close)
	f.url = server.URL
	return f
}

// do does a request, and gives the status and the answer.
func (f *fixture) do(method, path, body string) (int, string) {
	f.t.Helper()
	r, err := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+f.key)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(res.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return res.StatusCode, strings.TrimSpace(string(answer))
}

// step is a request and what has to come back: want is the status, and the fields that the
// answer has at least.
type step struct{ request, body, want string }

func (f *fixture) steps(list ...step) {
	f.t.Helper()
	for _, s := range list {
		method, path, _ := strings.Cut(s.request, " ")
		status, answer := f.do(method, path, s.body)
		code, fields, _ := strings.Cut(s.want, " ")
		if fmt.Sprint(status) != code {
			f.t.Errorf("%s %s: %d %s, want %s", s.request, s.body, status, answer, s.want)
			continue
		}
		if fields == "" {
			if answer != "" && status == http.StatusNoContent {
				f.t.Errorf("%s: %s", s.request, answer)
			}
			continue
		}
		var got, want any
		if err := json.Unmarshal([]byte(fields), &want); err != nil {
			f.t.Fatal(s.want, err)
		}
		if err := json.Unmarshal([]byte(answer), &got); err != nil || !has(got, want) {
			f.t.Errorf("%s %s:\n got %s\nwant %s", s.request, s.body, answer, fields)
		}
	}
}

// has tells whether an answer has all fields that are wanted. Lists have to be the same length.
func has(got, want any) bool {
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		for name, value := range want {
			have, there := got[name]
			ok = ok && there && has(have, value)
		}
		return ok
	case []any:
		got, ok := got.([]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for i := range want {
			if !has(got[i], want[i]) {
				return false
			}
		}
		return true
	}
	return got == want
}

func TestKeyNeeded(t *testing.T) {
	f := newFixture(t)
	for _, header := range []string{"", "Bearer", "Bearer ", "Bearer misiv_wrong", "Basic " + f.key, f.key} {
		for _, path := range []string{"/v1/domains", "/v1/nothing"} {
			r, _ := http.NewRequest("GET", f.url+path, nil)
			r.Header.Set("Authorization", header)
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("%q at %s: %s", header, path, res.Status)
			}
		}
	}
	f.steps(
		step{"GET /v1/server", "", `200 {"hostname": "mx.example.net", "version": "1.2", "sends": true}`},
		step{"GET /v1/nothing", "", `404 {"error": "not_found"}`},
		step{"PUT /v1/domains", "", `404 {"error": "not_found"}`},
	)
	if err := f.store.RemoveAPIKey(t.Context(), "panel"); err != nil {
		t.Fatal(err)
	}
	f.steps(step{"GET /v1/server", "", `401 {"error": "unauthorized"}`})
	if strings.Contains(f.log.String(), f.key) {
		t.Error("the log has the key")
	}
}

func TestDomains(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"GET /v1/domains", "", `200 {"domains": [], "next": null}`},
		step{"POST /v1/domains", `{"name": "Bücher.example"}`, `201 {"name": "xn--bcher-kva.example", "accounts": 0, "addresses": 0, "usedBytes": 0}`},
		step{"POST /v1/domains", `{"name": "bücher.example"}`, `409 {"error": "exists"}`},
		step{"POST /v1/domains", `{"name": "example.com"}`, `201 {"name": "example.com"}`},
		step{"POST /v1/domains", `{"name": "localhost"}`, `400 {"error": "invalid"}`},
		step{"POST /v1/domains", `{"domain": "example.org"}`, `400 {"error": "invalid", "message": "the body is not the JSON it should be: unknown field \"domain\""}`},
		step{"POST /v1/domains", `{"name": "example.org"} {}`, `400 {"error": "invalid"}`},
		step{"POST /v1/domains", ``, `400 {"error": "invalid"}`},
		step{"POST /v1/domains", `{"name": "` + strings.Repeat("x", maxBody) + `"}`, `413 {"error": "too_large"}`},
		step{"GET /v1/domains", "", `200 {"domains": [{"name": "example.com"}, {"name": "xn--bcher-kva.example"}], "next": null}`},
		step{"GET /v1/domains?limit=1", "", `200 {"domains": [{"name": "example.com"}], "next": "example.com"}`},
		step{"GET /v1/domains?limit=1&after=example.com", "", `200 {"domains": [{"name": "xn--bcher-kva.example"}], "next": null}`},
		step{"GET /v1/domains?limit=0", "", `400 {"error": "invalid"}`},
		step{"GET /v1/domains/EXAMPLE.com", "", `200 {"name": "example.com"}`},
		step{"GET /v1/domains/example.org", "", `404 {"error": "not_found", "message": "domain example.org: not found"}`},
		step{"POST /v1/accounts", `{"address": "ada@example.com"}`, `201`},
		step{"GET /v1/domains/example.com", "", `200 {"catchAll": null}`},
		step{"PATCH /v1/domains/example.com", `{"catchAll": "ada@example.com"}`, `200 {"name": "example.com", "catchAll": "ada@example.com"}`},
		step{"PATCH /v1/domains/example.com", `{}`, `200 {"catchAll": "ada@example.com"}`},
		step{"PATCH /v1/domains/example.com", `{"catchAll": "eve@example.com"}`, `404 {"error": "not_found"}`},
		step{"PATCH /v1/domains/example.com", `{"catchAll": ""}`, `400 {"error": "invalid"}`},
		step{"PATCH /v1/domains/example.org", `{"catchAll": null}`, `404 {"error": "not_found"}`},
		step{"PATCH /v1/domains/example.com", `{"catchAll": null}`, `200 {"catchAll": null}`},
		// An alias domain: made so, or made one.
		step{"GET /v1/domains/example.com", "", `200 {"aliasOf": null}`},
		step{"POST /v1/domains", `{"name": "example.net", "aliasOf": "Example.com"}`, `201 {"name": "example.net", "aliasOf": "example.com"}`},
		step{"POST /v1/domains", `{"name": "example.org", "aliasOf": "example.net"}`, `409 {"error": "alias_domain"}`},
		step{"POST /v1/domains", `{"name": "example.org", "aliasOf": "unknown.example"}`, `404 {"error": "not_found"}`},
		step{"GET /v1/domains/example.org", "", `404`},
		step{"PATCH /v1/domains/b%C3%BCcher.example", `{"aliasOf": "example.com"}`, `200 {"aliasOf": "example.com"}`},
		step{"PATCH /v1/domains/example.com", `{"aliasOf": "example.net"}`, `409 {"error": "alias_domain"}`},
		step{"PATCH /v1/domains/example.net", `{"aliasOf": "-"}`, `400 {"error": "invalid"}`},
		step{"PATCH /v1/domains/example.net", `{"aliasOf": null}`, `200 {"aliasOf": null}`},
		step{"DELETE /v1/domains/example.net", "", `204`},
		step{"DELETE /v1/domains/example.com", "", `409 {"error": "in_use", "message": "domain example.com: still in use by 1 of its addresses"}`},
		step{"DELETE /v1/domains/b%C3%BCcher.example", "", `204`},
		step{"DELETE /v1/domains/b%C3%BCcher.example", "", `404`},
	)
}

func TestDNS(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"POST /v1/domains", `{"name": "example.com"}`, `201`})
	status, answer := f.do("GET", "/v1/domains/example.com/dkim", "")
	var keys struct {
		Keys []struct {
			Selector, Algorithm string
			Signs               bool
			Record              Record
		}
	}
	if err := json.Unmarshal([]byte(answer), &keys); err != nil || status != 200 || len(keys.Keys) != 2 || keys.Keys[0].Algorithm != "rsa" || keys.Keys[1].Algorithm != "ed25519" ||
		!keys.Keys[0].Signs || !strings.HasPrefix(keys.Keys[0].Record.Value, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("%d %s", status, answer)
	}
	rsaSelector, edSelector := keys.Keys[0].Selector, keys.Keys[1].Selector
	records := fmt.Sprintf(`200 {"records": [
		{"purpose": "mx", "name": "example.com", "type": "MX", "ttl": 3600, "priority": 10, "value": "mx.example.net"},
		{"purpose": "spf", "name": "example.com", "type": "TXT", "value": "v=spf1 mx ~all"},
		{"purpose": "dkim", "name": "%s._domainkey.example.com", "type": "TXT", "value": %q},
		{"purpose": "dkim", "name": "%s._domainkey.example.com", "type": "TXT"},
		{"purpose": "dmarc", "name": "_dmarc.example.com", "type": "TXT", "value": "v=DMARC1; p=quarantine"},
		{"purpose": "clients", "name": "_jmap._tcp.example.com", "type": "SRV", "priority": 0, "weight": 1, "port": 443, "value": "mx.example.net"},
		{"purpose": "clients", "name": "_imaps._tcp.example.com", "port": 993},
		{"purpose": "clients", "name": "_submissions._tcp.example.com", "port": 465},
		{"purpose": "clients", "name": "_submission._tcp.example.com", "port": 587}]}`, rsaSelector, keys.Keys[0].Record.Value, edSelector)

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// As OpenSSL and OpenDKIM write it.
	old := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})
	imported, _ := json.Marshal(map[string]any{"selector": "default", "privateKey": string(old), "signs": true})
	f.steps(
		step{"GET /v1/domains/example.com/dns", "", records},
		step{"GET /v1/domains/example.org/dns", "", `404`},
		step{"GET /v1/domains/example.org/dkim", "", `404`},
		step{"POST /v1/domains/example.com/dkim", string(imported), `201 {"selector": "default", "algorithm": "rsa", "signs": true, "record": {"name": "default._domainkey.example.com"}}`},
		step{"POST /v1/domains/example.com/dkim", string(imported), `409 {"error": "exists"}`},
		step{"POST /v1/domains/example.com/dkim", `{"algorithm": "rsa"}`, `409 {"error": "exists"}`},
		step{"POST /v1/domains/example.com/dkim", `{"algorithm": "ed25519", "selector": "next"}`, `201 {"selector": "next", "algorithm": "ed25519", "signs": false}`},
		step{"POST /v1/domains/example.com/dkim", `{"algorithm": "dsa"}`, `400`},
		step{"POST /v1/domains/example.com/dkim", `{"algorithm": "rsa", "selector": "a b"}`, `400`},
		step{"POST /v1/domains/example.com/dkim", `{"privateKey": "x"}`, `400`},
		step{"POST /v1/domains/example.com/dkim", `{"privateKey": "x", "selector": "x"}`, `400 {"message": "the key is not in PEM"}`},
		step{"POST /v1/domains/example.com/dkim", `{}`, `400`},
		step{"POST /v1/domains/example.org/dkim", `{"algorithm": "ed25519"}`, `404`},
		step{"PATCH /v1/domains/example.com/dkim/next", `{"signs": true}`, `200 {"selector": "next", "signs": true}`},
		step{"PATCH /v1/domains/example.com/dkim/next", `{}`, `200 {"selector": "next", "signs": true}`},
		step{"PATCH /v1/domains/example.com/dkim/other", `{"signs": true}`, `404`},
		step{"PATCH /v1/domains/example.com/dkim/other", `{}`, `404`},
		step{"DELETE /v1/domains/example.com/dkim/" + edSelector, ``, `204`},
		step{"DELETE /v1/domains/example.com/dkim/" + edSelector, ``, `404`},
	)

	// The reports about encryption go to the postmaster of the server, once there is one.
	has := func(want bool) {
		t.Helper()
		_, answer := f.do("GET", "/v1/domains/example.com/dns", "")
		if got := strings.Contains(answer, `"name":"_smtp._tls.example.com","type":"TXT","ttl":3600,"value":"v=TLSRPTv1; rua=mailto:postmaster@example.net"`); got != want || !want && strings.Contains(answer, "tlsrpt") {
			t.Errorf("got %s", answer)
		}
	}
	f.steps(step{"POST /v1/domains", `{"name": "example.net"}`, `201`})
	has(false)
	f.steps(step{"POST /v1/accounts", `{"address": "postmaster@example.net", "password": "a long password"}`, `201`})
	has(true)

	signing, err := f.store.DKIMKeys(t.Context(), "example.com")
	if err != nil || len(signing) != 3 || !private.Equal(signing[1].Signer) {
		t.Errorf("signing: %v, %v", signing, err)
	}
	if _, answer := f.do("GET", "/v1/domains/example.com/dkim", ""); strings.Contains(strings.ToLower(answer), "private") {
		t.Errorf("a private key comes out: %s", answer)
	}
}

// With a platform key a new domain gets no keys of its own, and its records have that key until it
// has one that signs.
func TestPlatformKey(t *testing.T) {
	f := newFixture(t)
	_, private, _ := ed25519.GenerateKey(nil)
	platform := arc.Key{Selector: "vcp1", Signer: private}
	f.store.SetPlatformKey(platform)
	platform.Domain = "example.com"
	record, err := platform.Record()
	if err != nil {
		t.Fatal(err)
	}
	dkim := fmt.Sprintf(`{"purpose": "dkim", "name": "vcp1._domainkey.example.com", "type": "TXT", "value": %q}`, record)
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"GET /v1/domains/example.com/dkim", "", `200 {"keys": []}`},
		step{"GET /v1/domains/example.com/dns", "", `200 {"records": [{"purpose": "mx"}, {"purpose": "spf"}, ` + dkim + `, {"purpose": "dmarc"}, {}, {}, {}, {}]}`},
		step{"POST /v1/domains/example.com/dkim", `{"algorithm": "ed25519", "selector": "own"}`, `201 {"signs": false}`},
		step{"GET /v1/domains/example.com/dns", "", `200 {"records": [{}, {}, {"name": "own._domainkey.example.com"}, ` + dkim + `, {}, {}, {}, {}, {}]}`},
		step{"PATCH /v1/domains/example.com/dkim/own", `{"signs": true}`, `200`},
		step{"GET /v1/domains/example.com/dns", "", `200 {"records": [{}, {}, {"name": "own._domainkey.example.com"}, {"purpose": "dmarc"}, {}, {}, {}, {}]}`},
	)
}

func TestAccounts(t *testing.T) {
	f := newFixture(t)
	login := func(pw string, ok bool) {
		t.Helper()
		_, err := auth.New(f.store, slog.New(slog.DiscardHandler)).Login(context.Background(), "imap", netip.MustParseAddr("192.0.2.1"), "ada@example.com", pw)
		if (err == nil) != ok {
			t.Errorf("logging in with %q: %v", pw, err)
		}
	}
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"POST /v1/domains", `{"name": "example.org"}`, `201`},
		step{"GET /v1/accounts", ``, `200 {"accounts": [], "next": null}`},
		step{"POST /v1/accounts", `{"address": "Ada@example.com", "name": "Ada", "password": "correct horse", "aliases": ["info@example.org"], "quotaBytes": 1000}`,
			`201 {"address": "ada@example.com", "name": "Ada", "aliases": ["info@example.org"], "quotaBytes": 1000, "usedBytes": 0, "hasPassword": true, "suspended": false}`},
		step{"POST /v1/accounts", `{"address": "ada@example.com"}`, `409 {"error": "exists", "message": "address ada@example.com: already exists"}`},
		step{"POST /v1/accounts", `{"address": "bob@example.net"}`, `404 {"message": "domain example.net: not found"}`},
		step{"POST /v1/accounts", `{"address": "bob"}`, `400`},
		step{"POST /v1/accounts", `{"address": "bob@example.com", "aliases": ["b"]}`, `400`},
		step{"POST /v1/accounts", `{"address": "bob@example.com", "password": "short"}`, `400 {"message": "the password must have at least 8 characters"}`},
		step{"POST /v1/accounts", `{"address": "bob@example.com", "quotaBytes": 0}`, `400`},
		step{"POST /v1/accounts", `{"address": "bob@example.com", "name": "` + strings.Repeat("x", 256) + `"}`, `400`},
		step{"POST /v1/accounts", `{"address": "a+b/c&d@example.org"}`, `201 {"address": "a+b/c&d@example.org", "aliases": [], "quotaBytes": null, "hasPassword": false}`},
		step{"GET /v1/accounts/a+b%2Fc&d@example.org", ``, `200 {"address": "a+b/c&d@example.org"}`},
		step{"GET /v1/accounts", ``, `200 {"accounts": [{"address": "ada@example.com"}, {"address": "a+b/c&d@example.org"}], "next": null}`},
		step{"GET /v1/accounts?domain=example.com&limit=1", ``, `200 {"accounts": [{"address": "ada@example.com"}], "next": null}`},
		step{"GET /v1/accounts?domain=x", ``, `400`},
		step{"GET /v1/accounts?after=x", ``, `400`},
		step{"GET /v1/accounts/info@example.org", ``, `200 {"address": "ada@example.com"}`},
		step{"GET /v1/accounts/bob@example.com", ``, `404 {"message": "account bob@example.com: not found"}`},
	)
	login("correct horse", true)

	// The second page begins where the first one ended.
	_, answer := f.do("GET", "/v1/accounts?limit=1", "")
	var page struct{ Next string }
	if err := json.Unmarshal([]byte(answer), &page); err != nil || page.Next == "" {
		t.Fatal(answer, err)
	}
	f.steps(
		step{"GET /v1/accounts?limit=1&after=" + page.Next, ``, `200 {"accounts": [{"address": "a+b/c&d@example.org"}], "next": null}`},

		step{"PATCH /v1/accounts/ada@example.com", `{"name": "Ada Lovelace", "quotaBytes": null}`, `200 {"name": "Ada Lovelace", "quotaBytes": null, "hasPassword": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"quotaBytes": 5}`, `200 {"name": "Ada Lovelace", "quotaBytes": 5}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"quotaBytes": -5}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"quotaBytes": "5"}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"suspended": true}`, `200 {"suspended": true, "hasPassword": true}`},
		step{"PATCH /v1/accounts/bob@example.com", `{"suspended": true}`, `404`},
	)
	login("correct horse", false)
	f.steps(
		step{"PATCH /v1/accounts/ada@example.com", `{"suspended": false}`, `200 {"suspended": false, "quotaBytes": 5, "receiving": true, "sending": true, "reading": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"receiving": false, "reading": false}`, `200 {"receiving": false, "sending": true, "reading": false}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sending": false, "reading": true}`, `200 {"receiving": false, "sending": false, "reading": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"receiving": true, "sending": true}`, `200 {"receiving": true, "sending": true, "reading": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"password": "short"}`, `400`},
		// A login of a program that sends for others.
		step{"GET /v1/accounts/ada@example.com", ``, `200 {"sendsAs": [], "recipientsPerHour": null}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sendsAs": ["Shop.example", "xn--bcher-kva.example", "shop.example"], "recipientsPerHour": 1000}`,
			`200 {"sendsAs": ["shop.example", "xn--bcher-kva.example"], "recipientsPerHour": 1000}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sendsAs": ["*"], "recipientsPerHour": 0}`, `200 {"sendsAs": ["*"], "recipientsPerHour": 0}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"name": "Ada"}`, `200 {"sendsAs": ["*"], "recipientsPerHour": 0}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sendsAs": ["localhost"]}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sendsAs": ["*.example"]}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"recipientsPerHour": -1}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"sendsAs": [], "recipientsPerHour": null}`, `200 {"sendsAs": [], "recipientsPerHour": null}`},
	)
	login("correct horse", true)
	f.steps(step{"PATCH /v1/accounts/ada@example.com", `{"password": "battery staple"}`, `200 {"hasPassword": true}`})
	login("correct horse", false)
	login("battery staple", true)
	// From another mail server.
	f.steps(
		step{"PATCH /v1/accounts/ada@example.com", `{"passwordHash": "{BLF-CRYPT}$2y$05$ACTljjeqRDalvgRiT/C2iuWFs1SXBtbXRJ2mW8kmDB.luxj8g9epC"}`, `200 {"hasPassword": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"passwordHash": "{SSHA}abc"}`, `400`},
		step{"PATCH /v1/accounts/ada@example.com", `{"passwordHash": "$6$x$y", "password": "correct horse"}`, `400 {"message": "password and passwordHash: one of them is enough"}`},
	)
	login("battery staple", false)
	login("secret", true)
	f.steps(step{"PATCH /v1/accounts/ada@example.com", `{"password": null}`, `200 {"hasPassword": false}`})
	login("secret", false)

	f.steps(
		step{"POST /v1/accounts/ada@example.com/aliases", `{"address": "sales@example.com"}`, `201 {"aliases": ["sales@example.com", "info@example.org"]}`},
		step{"POST /v1/accounts/ada@example.com/aliases", `{"address": "sales@example.com"}`, `409`},
		step{"POST /v1/accounts/ada@example.com/aliases", `{"address": "sales@example.net"}`, `404`},
		step{"POST /v1/accounts/bob@example.com/aliases", `{"address": "x@example.com"}`, `404`},
		step{"DELETE /v1/accounts/ada@example.com/aliases/info@example.org", ``, `204`},
		step{"DELETE /v1/accounts/ada@example.com/aliases/info@example.org", ``, `404`},
		step{"DELETE /v1/accounts/ada@example.com/aliases/ada@example.com", ``, `400`},
		// Not the mailbox of somebody who only wanted to be rid of an alias.
		step{"DELETE /v1/accounts/sales@example.com", ``, `409 {"error": "alias", "message": "sales@example.com is an alias of the account ada@example.com"}`},
		step{"DELETE /v1/accounts/ada@example.com", ``, `204`},
		step{"DELETE /v1/accounts/ada@example.com", ``, `404`},
		step{"GET /v1/accounts?domain=example.com", ``, `200 {"accounts": []}`},
		step{"DELETE /v1/domains/example.com", ``, `204`},
	)
	for _, secret := range []string{"correct horse", "battery staple", f.key} {
		if strings.Contains(f.log.String(), secret) {
			t.Errorf("the log has %q", secret)
		}
	}
	if !strings.Contains(f.log.String(), "key=panel") || !strings.Contains(f.log.String(), "path=/v1/accounts/ada@example.com") {
		t.Errorf("the log does not say who did what: %s", f.log)
	}
}

func TestForwards(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"POST /v1/accounts", `{"address": "ada@example.com"}`, `201`},
		step{"GET /v1/forwards", ``, `200 {"forwards": []}`},
		step{"GET /v1/forwards/ada@example.com", ``, `404 {"error": "not_found"}`},
		step{"PUT /v1/forwards/ada@example.com", `{"to": ["Ada@example.org"], "keep": false}`, `200 {"address": "ada@example.com", "to": ["Ada@example.org"], "keep": false}`},
		step{"PUT /v1/forwards/ada@example.com", `{"to": ["b@example.org", "a@example.org"]}`, `200 {"to": ["a@example.org", "b@example.org"], "keep": true}`},
		step{"PUT /v1/forwards/sales@example.com", `{"to": ["ada@example.com"]}`, `200 {"address": "sales@example.com", "keep": false}`},
		step{"PUT /v1/forwards/sales@example.com", `{"to": ["ada@example.com"], "keep": true}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/forwards/sales@example.com", `{"to": ["sales@example.com"]}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/forwards/sales@example.com", `{"to": []}`, `400`},
		step{"PUT /v1/forwards/sales@example.com", `{"to": ["ada"]}`, `400`},
		step{"PUT /v1/forwards/sales@example.net", `{"to": ["ada@example.com"]}`, `404`},
		step{"GET /v1/forwards?domain=example.com", ``, `200 {"forwards": [{"address": "ada@example.com", "keep": true}, {"address": "sales@example.com", "to": ["ada@example.com"]}]}`},
		step{"GET /v1/forwards?domain=example.org", ``, `200 {"forwards": []}`},
		step{"DELETE /v1/forwards/sales@example.com", ``, `204`},
		step{"DELETE /v1/forwards/sales@example.com", ``, `404`},
		step{"GET /v1/accounts/ada@example.com", ``, `200`},
	)
}

func TestSpamPolicies(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"POST /v1/accounts", `{"address": "ada@example.com", "aliases": ["sales@example.com"]}`, `201`},
		step{"GET /v1/domains/example.com/spam", ``, `404 {"error": "not_found"}`},
		step{"PUT /v1/domains/example.com/spam", `{"block": ["Spam.example"]}`, `200 {"action": "junk", "level": "normal", "allow": [], "block": ["spam.example"]}`},
		step{"PUT /v1/domains/example.com/spam", `{"action": "drop"}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/domains/example.com/spam", `{"actions": "junk"}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/domains/example.net/spam", `{}`, `404`},
		step{"GET /v1/accounts/ada@example.com/spam", ``, `404 {"error": "not_found"}`},
		step{"PUT /v1/accounts/sales@example.com/spam", `{"action": "refuse", "level": "strict", "allow": ["grace@example.org"]}`, `200 {"action": "refuse", "level": "strict", "allow": ["grace@example.org"], "block": []}`},
		step{"GET /v1/accounts/ada@example.com/spam", ``, `200 {"action": "refuse"}`},
		step{"PUT /v1/accounts/eve@example.com/spam", `{}`, `404`},
		step{"DELETE /v1/accounts/ada@example.com/spam", ``, `204`},
		step{"DELETE /v1/accounts/ada@example.com/spam", ``, `404`},
		step{"DELETE /v1/domains/example.com/spam", ``, `204`},
		step{"GET /v1/domains/example.com/spam", ``, `404`},
	)
}

func TestVacationAndSieve(t *testing.T) {
	f := newFixture(t)
	f.store.SetDirectory(func(ctx context.Context, a address.Address) bool {
		if a.String() != "new@example.com" {
			return false
		}
		_, err := f.store.AddAccount(ctx, store.NewAccount{Address: a})
		return err == nil
	})
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"POST /v1/accounts", `{"address": "ada@example.com", "aliases": ["info@example.com"]}`, `201`},
		step{"GET /v1/accounts/ada@example.com/vacation", ``, `200 {"enabled": false, "fromDate": null, "toDate": null, "subject": null, "textBody": null, "htmlBody": null}`},
		step{"PUT /v1/accounts/info@example.com/vacation", `{"enabled": true, "fromDate": "2026-12-24T00:00:00+01:00", "toDate": "2027-01-02T00:00:00Z", "subject": "Away", "textBody": "Back in January."}`,
			`200 {"enabled": true, "fromDate": "2026-12-23T23:00:00Z", "toDate": "2027-01-02T00:00:00Z", "subject": "Away", "textBody": "Back in January.", "htmlBody": null}`},
		step{"PUT /v1/accounts/ada@example.com/vacation", `{"enabled": true, "fromDate": "2027-01-02T00:00:00Z", "toDate": "2026-12-24T00:00:00Z"}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/accounts/eve@example.com/vacation", `{"enabled": true}`, `404`},
		// An account that the directory has made a moment ago.
		step{"GET /v1/accounts/new@example.com/vacation", ``, `200 {"enabled": false}`},
		step{"DELETE /v1/accounts/ada@example.com/vacation", ``, `204`},
		step{"GET /v1/accounts/ada@example.com/vacation", ``, `200 {"enabled": false, "subject": null}`},

		step{"GET /v1/accounts/ada@example.com/sieve", ``, `200 {"scripts": []}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/rules", `{"content": "require \"fileinto\";\nif header :contains \"subject\" \"invoice\" { fileinto \"Invoices\"; }\n", "active": true}`,
			`201 {"name": "rules", "active": true}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/rules", `{"content": "keep;\n"}`, `200 {"name": "rules", "active": true, "content": "keep;\n"}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/other", `{"content": "nonsense"}`, `400 {"error": "invalid"}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/other", `{"content": "discard;\n", "active": false}`, `201 {"name": "other", "active": false}`},
		step{"GET /v1/accounts/ada@example.com/sieve", ``, `200 {"scripts": [{"name": "rules", "active": true}, {"name": "other", "active": false}]}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/rules", `{"content": "keep;\n", "active": false}`, `200 {"active": false}`},
		step{"GET /v1/accounts/ada@example.com/sieve/rules", ``, `200 {"name": "rules", "active": false, "content": "keep;\n"}`},
		step{"PUT /v1/accounts/ada@example.com/sieve/other", `{"content": "discard;\n", "active": true}`, `200 {"active": true}`},
		step{"DELETE /v1/accounts/ada@example.com/sieve/other", ``, `204`},
		step{"DELETE /v1/accounts/ada@example.com/sieve/other", ``, `404`},
		step{"GET /v1/accounts/ada@example.com/sieve", ``, `200 {"scripts": [{"name": "rules", "active": false}]}`},
	)
}

func TestOpenPGP(t *testing.T) {
	f := newFixture(t)
	content, err := os.ReadFile("../openpgp/testdata/ada.asc")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"publicKey": string(content)})
	key := string(body)
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, `201`},
		step{"POST /v1/accounts", `{"address": "ada@example.com", "aliases": ["info@example.com"]}`, `201`},
		step{"GET /v1/openpgp/ada@example.com", ``, `404 {"error": "not_found"}`},
		step{"DELETE /v1/openpgp/ada@example.com", ``, `404`},
		step{"PUT /v1/openpgp/ada@example.com", `{"publicKey": "hello"}`, `400 {"message": "this is not a public OpenPGP key"}`},
		step{"PUT /v1/openpgp/info@example.com", key, `400 {"message": "the key has no user ID with this address"}`},
		step{"PUT /v1/openpgp/bob@example.com", key, `404`},
		step{"PUT /v1/openpgp/ada", key, `400`},
		step{"PUT /v1/openpgp/ada@example.com", key, `200 {"address": "ada@example.com", "fingerprint": "3a8da971574b5d84f6755c33d82d4fffa06669c4"}`},
	)
	// What comes out can go in again.
	_, answer := f.do("GET", "/v1/openpgp/ada@example.com", "")
	var out struct{ PublicKey string }
	if err := json.Unmarshal([]byte(answer), &out); err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(out)
	f.steps(step{"PUT /v1/openpgp/ada@example.com", strings.Replace(string(body), "PublicKey", "publicKey", 1), `200`})

	const record = `"name":"openpgpkey.example.com","type":"CNAME","ttl":3600,"value":"mx.example.net"`
	if _, records := f.do("GET", "/v1/domains/example.com/dns", ""); !strings.Contains(records, record) {
		t.Errorf("DNS: %s", records)
	}
	f.steps(step{"DELETE /v1/openpgp/ada@example.com", ``, `204`}, step{"GET /v1/openpgp/ada@example.com", ``, `404`})
	if _, records := f.do("GET", "/v1/domains/example.com/dns", ""); strings.Contains(records, "openpgpkey") {
		t.Errorf("DNS without keys: %s", records)
	}
}

func TestStats(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"POST /v1/domains", `{"name": "example.com"}`, `201`})
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	today := time.Now().UTC().Truncate(24 * time.Hour)
	for _, add := range []struct {
		at   time.Time
		list []store.Stat
	}{
		{day.Add(time.Minute), []store.Stat{{Name: "in.messages", Count: 3}, {Name: "in.messages", Domain: "example.com", Count: 2}}},
		{day.Add(2 * time.Minute), []store.Stat{{Name: "in.messages", Count: 1}, {Name: "delivery.bounced", Count: 1}}},
		{day.Add(24 * time.Hour), []store.Stat{{Name: "in.messages", Count: 4}, {Name: "in.messages", Domain: "example.com", Count: 4}}},
	} {
		if err := f.store.AddStats(t.Context(), add.at, add.list); err != nil {
			t.Fatal(err)
		}
	}
	f.steps(
		step{"GET /v1/stats?from=2026-12-14&to=2026-12-16", "", `200 {"from": "2026-12-14", "to": "2026-12-16", "domain": null,
			"totals": {"in.messages": 8, "delivery.bounced": 1},
			"days": [{"day": "2026-12-15", "counts": {"in.messages": 4, "delivery.bounced": 1}}, {"day": "2026-12-16", "counts": {"in.messages": 4}}]}`},
		step{"GET /v1/stats?from=2026-12-15&to=2026-12-15&domain=Example.COM", "", `200 {"domain": "example.com", "totals": {"in.messages": 2},
			"days": [{"day": "2026-12-15", "counts": {"in.messages": 2}}]}`},
		step{"GET /v1/stats?domain=example.org", "", `404 {"error": "not_found"}`},
		step{"GET /v1/stats?from=2026-12-16&to=2026-12-15", "", `400 {"error": "invalid"}`},
		step{"GET /v1/stats?from=2025-11-01&to=2026-12-15", "", `400 {"error": "invalid"}`},
		step{"GET /v1/stats?from=yesterday", "", `400 {"error": "invalid"}`},
		step{"GET /v1/stats", "", `200 {"from": "` + today.AddDate(0, 0, -29).Format(time.DateOnly) + `", "to": "` + today.Format(time.DateOnly) + `"}`},
		step{"GET /v1/stats/minutes?from=2026-12-15T00:00:00Z&to=2026-12-15T00:02:00Z", "", `200 {"minutes": [
			{"minute": "2026-12-15T00:01:00Z", "counts": {"in.messages": 3}}]}`},
		step{"GET /v1/stats/minutes?from=2026-12-14T00:00:00Z&to=2026-12-15T00:02:00Z", "", `400 {"error": "invalid"}`},
		step{"GET /v1/stats/minutes", "", `200 {"minutes": []}`},
		step{"GET /v1/stats/domains?from=2026-12-15&to=2026-12-16", "", `200 {"domains": [{"domain": "example.com", "counts": {"in.messages": 6}}]}`},
	)
}

func TestClients(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"POST /v1/domains", `{"name": "example.com"}`, `201`}, step{"POST /v1/accounts", `{"address": "ada@example.com"}`, `201`})
	ada, err := f.store.FindAccount(t.Context(), address.Address{Local: "ada", Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	thunderbird := store.Client{Protocol: "imap", Program: "Thunderbird", Version: "128.5.0", OS: "Linux", Security: "tls", TLSVersion: "1.3", IPVersion: 6}
	if err := f.store.AddClients(t.Context(), day, []store.ClientLogins{{Account: ada, Client: thunderbird, Logins: 3},
		{Account: ada, Client: store.Client{Protocol: "submission", Security: "starttls", TLSVersion: "1.2", IPVersion: 4}, Logins: 1}}); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"GET /v1/clients?from=2026-12-15&to=2026-12-15", "", `200 {"from": "2026-12-15", "to": "2026-12-15", "domain": null, "accounts": 1, "logins": 4,
			"programs": [{"program": "Thunderbird", "accounts": 1, "logins": 3}, {"program": "", "accounts": 1, "logins": 1}],
			"versions": [{"program": "Thunderbird", "version": "128.5.0", "accounts": 1, "logins": 3}, {"program": "", "version": "", "accounts": 1, "logins": 1}],
			"systems": [{"os": "Linux", "accounts": 1, "logins": 3}, {"os": "", "accounts": 1, "logins": 1}],
			"systemVersions": [{"os": "Linux", "osVersion": ""}, {"os": "", "osVersion": ""}],
			"protocols": [{"protocol": "imap", "logins": 3}, {"protocol": "submission", "logins": 1}],
			"security": [{"protocol": "imap", "security": "tls"}, {"protocol": "submission", "security": "starttls"}],
			"tlsVersions": [{"tlsVersion": "1.3"}, {"tlsVersion": "1.2"}],
			"ipVersions": [{"ipVersion": "6"}, {"ipVersion": "4"}]}`},
		step{"GET /v1/clients?from=2026-12-15&to=2026-12-15&domain=example.com", "", `200 {"domain": "example.com", "accounts": 1}`},
		step{"GET /v1/clients?from=2026-12-16&to=2026-12-16", "", `200 {"accounts": 0, "logins": 0, "programs": []}`},
		step{"GET /v1/clients?domain=example.org", "", `404 {"error": "not_found"}`},
		step{"GET /v1/accounts/ada@example.com/clients?from=2026-12-01&to=2026-12-31", "", `200 {"address": "ada@example.com", "clients": [
			{"protocol": "imap", "program": "Thunderbird", "version": "128.5.0", "os": "Linux", "osVersion": "", "security": "tls", "tlsVersion": "1.3",
			 "ipVersion": 6, "firstDay": "2026-12-15", "lastDay": "2026-12-15", "logins": 3},
			{"protocol": "submission", "program": "", "logins": 1}]}`},
		step{"GET /v1/accounts/nobody@example.com/clients", "", `404 {"error": "not_found"}`},
	)
}

func TestBlocked(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"POST /v1/domains", `{"name": "example.com"}`, `201`})
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if err := f.store.AddBlocked(t.Context(), day, []store.Blocked{
		{ToDomain: "example.com", Reason: "refused blocklist zen.spamhaus.org", IP: "192.0.2.1", FromDomain: "spam.example", Count: 3},
		{ToDomain: "example.com", Reason: "junk filter", IP: "2001:db8::1", FromDomain: "bank.example", Count: 1},
	}); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"GET /v1/blocked?from=2026-12-15&to=2026-12-16", "", `200 {"from": "2026-12-15", "to": "2026-12-16", "domain": null, "ip": null, "sender": null,
			"total": 4,
			"reasons": [{"value": "refused blocklist zen.spamhaus.org", "count": 3}, {"value": "junk filter", "count": 1}],
			"servers": [{"value": "192.0.2.1", "count": 3, "reasons": ["refused blocklist zen.spamhaus.org"]}, {"value": "2001:db8::1", "count": 1}],
			"senders": [{"value": "spam.example", "count": 3}, {"value": "bank.example", "count": 1, "reasons": ["junk filter"]}],
			"domains": [{"value": "example.com", "count": 4, "reasons": ["junk filter", "refused blocklist zen.spamhaus.org"]}],
			"days": [{"day": "2026-12-15", "counts": {"refused blocklist zen.spamhaus.org": 3, "junk filter": 1}}]}`},
		step{"GET /v1/blocked?from=2026-12-15&to=2026-12-15&sender=Bank.Example", "", `200 {"sender": "bank.example", "total": 1, "servers": [{"value": "2001:db8::1"}]}`},
		step{"GET /v1/blocked?from=2026-12-15&to=2026-12-15&ip=::ffff:192.0.2.1&domain=example.com", "", `200 {"ip": "192.0.2.1", "total": 3}`},
		step{"GET /v1/blocked?ip=nonsense", "", `400 {"error": "invalid"}`},
		step{"GET /v1/blocked?domain=example.org", "", `404 {"error": "not_found"}`},
		step{"GET /v1/blocked?from=2026-12-16&to=2026-12-16", "", `200 {"total": 0, "reasons": [], "days": []}`},
	)
}

func TestSpamHistory(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"POST /v1/domains", `{"name": "example.com"}`, `201`})
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	score := 0.99
	if err := f.store.AddSpamHistory(t.Context(), []store.SpamHistory{
		{At: at, LogID: "abc", IP: "192.0.2.1", Helo: "mail.bank.example", MailFrom: "info@bank.example", Author: "info@bank.example", AuthorName: "Bank",
			Subject: "Your account", Size: 100, SPF: "pass", DKIM: []string{"bank.example=pass"}, DMARC: "pass", Outcome: "junk", Reasons: []string{"own filter"},
			Duration: 20 * time.Millisecond, To: []store.SpamHistoryTo{{Address: "ada@example.com", Outcome: "junk", Score: &score}}},
		{At: at.Add(time.Minute), IP: "2001:db8::1", MailFrom: "", Outcome: "refused", Reasons: []string{"2001:db8::1 is on the blocklist bl.example"},
			To: []store.SpamHistoryTo{{Address: "grace@elsewhere.example", Outcome: "refused"}}},
	}); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"GET /v1/spam/history", "", `200 {"domain": null, "outcome": null, "next": null, "counts": {"inbox": 0, "junk": 1, "refused": 1, "deferred": 0},
			"entries": [{"id": 2, "at": "2026-12-15T10:01:00Z", "logId": null, "ip": "2001:db8::1", "mailFrom": "", "subject": null, "outcome": "refused",
			  "reasons": ["2001:db8::1 is on the blocklist bl.example"], "dkim": [], "to": [{"address": "grace@elsewhere.example", "outcome": "refused", "score": null}]},
			 {"id": 1, "logId": "abc", "helo": "mail.bank.example", "author": "info@bank.example", "authorName": "Bank", "subject": "Your account", "size": 100,
			  "spf": "pass", "dkim": ["bank.example=pass"], "dmarc": "pass", "arc": null, "outcome": "junk", "reasons": ["own filter"], "milliseconds": 20,
			  "to": [{"address": "ada@example.com", "outcome": "junk", "score": 0.99}]}]}`},
		step{"GET /v1/spam/history?limit=1", "", `200 {"next": 2, "entries": [{"id": 2}]}`},
		step{"GET /v1/spam/history?before=2", "", `200 {"next": null, "entries": [{"id": 1}]}`},
		step{"GET /v1/spam/history?domain=Example.com&outcome=junk", "", `200 {"domain": "example.com", "outcome": "junk", "counts": {"junk": 1, "refused": 0}, "entries": [{"id": 1}]}`},
		step{"GET /v1/spam/history?sender=bank.example&q=ACCOUNT&ip=192.0.2.1", "", `200 {"q": "ACCOUNT", "entries": [{"id": 1}]}`},
		step{"GET /v1/spam/history?outcome=spam", "", `400 {"error": "invalid"}`},
		step{"GET /v1/spam/history?limit=501", "", `400 {"error": "invalid"}`},
		step{"GET /v1/spam/history?domain=example.org", "", `404 {"error": "not_found"}`},
		step{"GET /v1/spam/history/1", "", `200 {"id": 1, "logId": "abc", "to": [{"address": "ada@example.com"}]}`},
		step{"GET /v1/spam/history/3", "", `404 {"error": "not_found"}`},
		step{"GET /v1/spam/history/x", "", `404 {"error": "not_found"}`},
		step{"GET /v1/spam/throughput?from=2026-12-15T09:58:00Z&to=2026-12-15T10:03:00Z&step=120", "", `200 {"from": "2026-12-15T09:58:00Z", "to": "2026-12-15T10:04:00Z",
			"step": 120, "outcomes": {"inbox": [0, 0, 0], "junk": [0, 1, 0], "refused": [0, 1, 0], "deferred": [0, 0, 0]}}`},
		step{"GET /v1/spam/throughput?from=2026-12-15T09:00:00Z&to=2026-12-15T11:00:00Z&step=3600&ip=192.0.2.1", "", `200 {"ip": "192.0.2.1",
			"outcomes": {"junk": [0, 1, 0], "refused": [0, 0, 0]}}`},
		step{"GET /v1/spam/status?from=2026-12-15T00:00:00Z&to=2026-12-16T00:00:00Z", "", `200 {"from": "2026-12-15T00:00:00Z", "to": "2026-12-16T00:00:00Z",
			"counts": {"inbox": 0, "junk": 1, "refused": 1, "deferred": 0},
			"servers": [{"value": "192.0.2.1", "total": 1, "counts": {"junk": 1}}, {"value": "2001:db8::1", "total": 1, "counts": {"refused": 1}}],
			"senders": [{"value": "", "total": 1}, {"value": "bank.example", "total": 1}],
			"domains": [{"value": "elsewhere.example", "total": 1, "counts": {"refused": 1}}, {"value": "example.com", "total": 1, "counts": {"junk": 1}}]}`},
		step{"GET /v1/spam/status?from=2026-12-15T10:00:30Z&to=2026-12-16T00:00:00Z&sender=bank.example", "", `200 {"sender": "bank.example",
			"counts": {"junk": 0, "refused": 0}, "servers": [], "senders": [], "domains": []}`},
		step{"GET /v1/spam/status?from=2026-12-16T00:00:00Z&to=2026-12-15T00:00:00Z", "", `400 {"error": "invalid"}`},
		step{"GET /v1/spam/throughput?step=30", "", `400 {"error": "invalid"}`},
		step{"GET /v1/spam/throughput?from=2026-12-01T00:00:00Z&to=2026-12-15T00:00:00Z&step=60", "", `400 {"error": "invalid"}`},
		step{"GET /v1/spam/throughput?from=2026-12-15T00:00:00Z&to=2026-12-14T00:00:00Z", "", `400 {"error": "invalid"}`},
	)
}

func TestSpamScan(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"POST /v1/spam/scan?ip=::ffff:192.0.2.1&helo=mx.example.org&from=ada@example.org&to=grace@example.com", "From: ada@example.org\n\nhello\n",
			`200 {"outcome": "junk", "reasons": ["blocklist junk.example"], "answer": null, "author": "ada@example.org",
			"spf": {"result": "none", "domain": null}, "dkim": [], "dmarc": {"result": "none"}, "arc": {"result": "none"},
			"servers": [{"list": "junk.example", "reason": null, "refuse": false}], "young": null, "filter": null,
			"shared": {"judged": false, "score": null, "limit": 0.99, "spam": 3, "ham": 4}, "own": 0.5}`},
	)
	if r := f.scanned; r.IP.String() != "::ffff:192.0.2.1" || r.Helo != "mx.example.org" || r.MailFrom != "ada@example.org" || r.To != "grace@example.com" ||
		string(r.Content) != "From: ada@example.org\n\nhello\n" {
		t.Errorf("scanned %+v", r)
	}
	f.steps(
		step{"POST /v1/spam/scan?to=nobody@example.com", "From: ada@example.org\n\nhello\n", `400 {"error": "invalid", "message": "to is a recipient here"}`},
		step{"POST /v1/spam/scan?ip=nonsense", "From: ada@example.org\n\nhello\n", `400 {"error": "invalid"}`},
		step{"POST /v1/spam/scan", "", `400 {"error": "invalid"}`},
		step{"POST /v1/spam/learn?spam=true", "From: shop@pills.example\nSubject: pills\n\ncheap pills\n", `200 {"spam": true, "learned": true}`},
		step{"POST /v1/spam/learn?spam=true", "From: shop@pills.example\r\nSubject: pills\r\n\r\ncheap pills\r\n", `200 {"spam": true, "learned": false}`},
		step{"POST /v1/spam/learn?spam=false", "From: shop@pills.example\nSubject: pills\n\ncheap pills\n", `200 {"spam": false, "learned": true}`},
		step{"POST /v1/spam/learn", "From: shop@pills.example\n\ncheap pills\n", `400 {"error": "invalid"}`},
	)
	// A message can be larger than other requests.
	large := "From: ada@example.org\n\n" + strings.Repeat("hello\n", 300_000)
	if status, answer := f.do("POST", "/v1/spam/scan", large); status != http.StatusOK {
		t.Errorf("a large message: %d %s", status, answer)
	}
}

func TestSpamSettings(t *testing.T) {
	f := newFixture(t)
	f.steps(step{"GET /v1/spam/settings", "", `200 {"blocklists": ["zen.example"], "junkBlocklists": [], "domainBlocklists": [],
		"filter": null, "clamd": null, "attachments": "refuse", "newDomainDays": 7, "youngDomainDays": 0, "historyDays": 0,
		"recipientsPerHour": 200, "maxMessageBytes": 1048576, "trustedArcSealers": [], "trustedNetworks": [],
		"scores": {"spam": 0.95, "sure": 0.99, "young": 0.15},
		"own": {"needs": {"spam": 10, "ham": 20}, "accounts": 0, "taught": 0, "judging": 0},
		"shared": {"needs": {"spam": 100, "ham": 200}, "learned": {"spam": 0, "ham": 0}, "judges": false, "sharing": 0, "most": 5000}}`})
}

func TestDirectory(t *testing.T) {
	has := store.DirectoryHas{Domains: true, Aliases: true, Password: true, Quota: true}
	f := newFixtureWith(t, &has)
	parse := func(text string) address.Address {
		a, err := address.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if _, err := f.store.ApplyDirectory(t.Context(), store.Directory{
		Has: has, Domains: []string{"example.com"},
		Accounts: []store.DirectoryAccount{{Address: parse("ada@example.com")}},
		Aliases:  []store.DirectoryAlias{{Address: parse("info@example.com"), To: []address.Address{parse("ada@example.com")}}},
	}, true, false); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"POST /v1/domains", `{"name": "example.org"}`, `409 {"error": "directory"}`},
		step{"GET /v1/domains/example.com", "", `200 {"fromDirectory": true}`},
		step{"DELETE /v1/domains/example.com", "", `409 {"error": "directory"}`},
		step{"PATCH /v1/domains/example.com", `{"catchAll": null}`, `409 {"error": "directory"}`},
		step{"PATCH /v1/domains/example.com", `{"aliasOf": null}`, `409 {"error": "directory", "message": "what example.com is an alias of comes from the directory (MISIV_DIRECTORY_URL): change it there"}`},
		step{"GET /v1/accounts/ada@example.com", "", `200 {"fromDirectory": true}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"quotaBytes": 5}`, `409 {"error": "directory", "message": "the quotaBytes of ada@example.com comes from the directory (MISIV_DIRECTORY_URL): change it there"}`},
		step{"PATCH /v1/accounts/ada@example.com", `{"password": "a long password"}`, `409 {"error": "directory"}`},
		// The directory has no names.
		step{"PATCH /v1/accounts/ada@example.com", `{"name": "Ada"}`, `200 {"name": "Ada"}`},
		step{"DELETE /v1/accounts/ada@example.com", "", `409 {"error": "directory"}`},
		step{"DELETE /v1/accounts/ada@example.com/aliases/info@example.com", "", `409 {"error": "directory"}`},
		step{"PUT /v1/forwards/ada@example.com", `{"to": ["x@elsewhere.example"]}`, `409 {"error": "directory"}`},
		step{"PUT /v1/forwards/info@example.com", `{"to": ["x@elsewhere.example"]}`, `409 {"error": "directory"}`},
		// What does not come from there can be changed here.
		step{"POST /v1/accounts", `{"address": "local@example.com"}`, `201 {"fromDirectory": false}`},
		step{"POST /v1/accounts/local@example.com/aliases", `{"address": "extra@example.com"}`, `201`},
		step{"DELETE /v1/accounts/local@example.com/aliases/extra@example.com", "", `204`},
		step{"PUT /v1/forwards/local@example.com", `{"to": ["x@elsewhere.example"]}`, `200`},
		step{"DELETE /v1/accounts/local@example.com", "", `204`},
	)
}
