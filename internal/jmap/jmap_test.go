// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// fixture is a server with the accounts ada (a1) and grace (a2). The mailboxes of ada have
// the IDs f1 to f6 in the order of inbox, drafts, sent, archive, junk and trash.
type fixture struct {
	t       *testing.T
	ctx     context.Context
	handler *Handler
	server  *httptest.Server
	store   *store.Store
	spooler *blob.Spooler
	clock   time.Time
	roles   map[string]string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	database := testdb.New(t)
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	hub := changes.NewHub()
	f := &fixture{
		t: t, ctx: context.Background(), store: store.New(database, disk, hub), spooler: spooler,
		clock: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), roles: map[string]string{},
	}
	if err := f.store.AddDomain(f.ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ada", "grace"} {
		a := address.Address{Local: name, Domain: "example.com"}
		if _, err := f.store.AddAccount(f.ctx, store.NewAccount{Address: a, PasswordHash: password.Hash(name + "'s password")}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.store.Mailboxes(f.ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		f.roles[m.Role] = formatID(mailboxPrefix, m.ID)
	}
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	f.handler = New(Options{Store: f.store, Hub: hub, Auth: auth.New(f.store, log), Spooler: spooler, PushKey: "the public key", MaxUploadBytes: 1 << 20, Log: log})
	f.server = httptest.NewServer(f.handler)
	t.Cleanup(f.server.Close)
	t.Cleanup(f.handler.stop)
	return f
}

// deliver puts a message in the inbox of ada, a minute after the one before, and gives its
// ID.
func (f *fixture) deliver(raw string) string {
	f.t.Helper()
	spool := f.spooler.New(1 << 24)
	defer spool.Close()
	io.WriteString(spool, strings.ReplaceAll(raw, "\n", "\r\n"))
	f.clock = f.clock.Add(time.Minute)
	if _, err := f.store.Deliver(f.ctx, store.Route{Accounts: []uint64{1}}, store.RoleInbox, spool, f.clock, nil); err != nil {
		f.t.Fatal(err)
	}
	found, err := f.store.Query(f.ctx, 1, store.Query{Limit: 1})
	if err != nil {
		f.t.Fatal(err)
	}
	return formatID(emailPrefix, found.IDs[0])
}

func (f *fixture) request(method, path, body string, header ...string) (*http.Response, string) {
	f.t.Helper()
	r, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	r.SetBasicAuth("ada@example.com", "ada's password")
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(res.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return res, string(answer)
}

// call does method calls, each written as name and arguments, and gives the answers in the
// same form. In the text $inbox and the other roles are the IDs of those mailboxes.
func (f *fixture) call(calls ...string) []string {
	f.t.Helper()
	var list []string
	for i := 0; i < len(calls); i += 2 {
		list = append(list, fmt.Sprintf("[%q, %s, \"c%d\"]", calls[i], f.fill(calls[i+1]), i/2))
	}
	using := `"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:sieve"`
	if f.handler.Outbox != nil {
		using += `, "urn:ietf:params:jmap:submission"`
	}
	res, body := f.request("POST", "/jmap/api", `{"using": [`+using+`], "methodCalls": [`+strings.Join(list, ",")+`]}`)
	if res.StatusCode != 200 {
		f.t.Fatalf("%s: %s", res.Status, body)
	}
	var answer struct{ MethodResponses [][3]json.RawMessage }
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		f.t.Fatalf("%v: %s", err, body)
	}
	var out []string
	for _, r := range answer.MethodResponses {
		out = append(out, strings.Trim(string(r[0]), `"`), string(r[1]))
	}
	return out
}

func (f *fixture) fill(s string) string {
	for role, id := range f.roles {
		s = strings.ReplaceAll(s, "$"+role, id)
	}
	return s
}

// one does one call and compares part of its answer: what is in want has to be there and
// be the same, and other properties are not looked at.
func (f *fixture) one(method, args, want string) map[string]any {
	f.t.Helper()
	got := f.call(method, args)
	name, rest, _ := strings.Cut(want, " ")
	if len(got) != 2 || got[0] != name {
		f.t.Errorf("%s %s:\n got %s\nwant %s", method, args, strings.Join(got, " "), want)
		return nil
	}
	if path, ok := differs(got[1], f.fill(rest)); ok {
		f.t.Errorf("%s %s: %s differs\n got %s\nwant %s", method, args, path, got[1], rest)
	}
	var o map[string]any
	json.Unmarshal([]byte(got[1]), &o)
	return o
}

func differs(got, want string) (string, bool) {
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		return err.Error(), true
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		return "want: " + err.Error(), true
	}
	return compare(g, w, "")
}

func compare(got, want any, path string) (string, bool) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return path, true
		}
		for key, value := range w {
			if _, there := g[key]; !there {
				return path + "/" + key, true
			}
			if at, different := compare(g[key], value, path+"/"+key); different {
				return at, true
			}
		}
		return "", false
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return path, true
		}
		for i := range w {
			if at, different := compare(g[i], w[i], fmt.Sprintf("%s/%d", path, i)); different {
				return at, true
			}
		}
		return "", false
	}
	return path, !reflect.DeepEqual(got, want)
}

func TestSession(t *testing.T) {
	f := newFixture(t)
	res, body := f.request("GET", "/.well-known/jmap", "", "X-Forwarded-Proto", "https")
	url := strings.Replace(f.server.URL, "http:", "https:", 1)
	if path, different := differs(body, `{"username": "ada@example.com", "primaryAccounts": {"urn:ietf:params:jmap:mail": "a1"},
		"accounts": {"a1": {"name": "ada@example.com", "isPersonal": true, "isReadOnly": false, "accountCapabilities": {"urn:ietf:params:jmap:mail": {"maxMailboxDepth": 20}}}},
		"capabilities": {"urn:ietf:params:jmap:core": {"maxSizeUpload": 1048576, "maxObjectsInGet": 500}, "urn:ietf:params:jmap:mail": {}},
		"apiUrl": "`+url+`/jmap/api", "downloadUrl": "`+url+`/jmap/download/{accountId}/{blobId}/{name}?type={type}"}`); different {
		t.Errorf("%s differs: %s", path, body)
	}
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Cache-Control") != "no-cache, no-store, must-revalidate" {
		t.Errorf("header %v", res.Header)
	}
	var session, answer map[string]any
	json.Unmarshal([]byte(body), &session)
	_, body = f.request("POST", "/jmap/api", `{"using": [], "methodCalls": []}`, "X-Forwarded-Proto", "https")
	json.Unmarshal([]byte(body), &answer)
	if session["state"] == "" || session["state"] != answer["sessionState"] {
		t.Errorf("the state is %v and %v", session["state"], answer["sessionState"])
	}

	// Also the second time, when it is not made again, and for somebody else or with another name
	// of the server it is another one.
	states := map[any]string{}
	for _, header := range [][]string{{}, {"X-Forwarded-Proto", "https"}, {"Authorization", "Basic Z3JhY2VAZXhhbXBsZS5jb206Z3JhY2UncyBwYXNzd29yZA=="}} {
		for range 2 {
			_, body := f.request("GET", "/.well-known/jmap", "", header...)
			json.Unmarshal([]byte(body), &session)
			_, body = f.request("POST", "/jmap/api", `{"using": [], "methodCalls": []}`, header...)
			json.Unmarshal([]byte(body), &answer)
			if session["state"] != answer["sessionState"] {
				t.Errorf("%v: the state is %v and %v", header, session["state"], answer["sessionState"])
			}
		}
		if other, there := states[session["state"]]; there {
			t.Errorf("%v has the state of %v", header, other)
		}
		states[session["state"]] = fmt.Sprint(header)
	}
	for capability := range session["capabilities"].(map[string]any) {
		if _, body := f.request("POST", "/jmap/api", `{"using": ["`+capability+`"], "methodCalls": []}`); strings.Contains(body, "unknownCapability") {
			t.Errorf("%s: %s", capability, body)
		}
	}

	for what, header := range map[string][]string{
		"no password":    {"Authorization", ""},
		"wrong password": {"Authorization", "Basic YWRhQGV4YW1wbGUuY29tOndyb25n"},
		"another scheme": {"Authorization", "Bearer abc"},
	} {
		res, _ := f.request("GET", "/.well-known/jmap", "", header...)
		if res.StatusCode != 401 || !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Basic ") {
			t.Errorf("%s: %s", what, res.Status)
		}
	}
	// The question of a browser before it sends the password.
	res, _ = f.request("OPTIONS", "/jmap/api", "", "Authorization", "")
	if res.StatusCode != 204 || !strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("OPTIONS: %s %v", res.Status, res.Header)
	}
}

// TestOpenPGP publishes a key and finds it, as GnuPG and others do.
func TestOpenPGP(t *testing.T) {
	f := newFixture(t)
	key, err := os.ReadFile("../openpgp/testdata/ada.asc")
	if err != nil {
		t.Fatal(err)
	}
	const (
		hash  = "huin1uygftjfco69ypidm11zuqef9jyy"
		found = "/.well-known/openpgpkey/example.com/hu/" + hash + "?l=ada"
	)
	// everybody asks without a password.
	everybody := func(host, path string) (int, string) {
		t.Helper()
		r, err := http.NewRequest("GET", f.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = host
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	for _, path := range []string{found, "/.well-known/openpgpkey/example.com/policy"} {
		if status, _ := everybody("openpgpkey.example.com", path); status != http.StatusNotFound {
			t.Errorf("%s before there is a key: %d", path, status)
		}
	}
	for _, test := range []struct {
		method, address, body string
		want                  int
		says                  string
	}{
		{"GET", "ada@example.com", "", 404, ""},
		{"DELETE", "ada@example.com", "", 404, ""},
		{"PUT", "grace@example.com", string(key), 404, "not an address of yours"},
		{"PUT", "bob@example.com", string(key), 404, "not an address of yours"},
		{"PUT", "ada", string(key), 404, "not an address of yours"},
		{"PUT", "ada@example.com", "hello", 400, "not a public OpenPGP key"},
		{"PUT", "ada@example.com", strings.Repeat("a", maxKeyUpload+1), 413, "too large"},
		{"PUT", "Ada@Example.com", string(key), 204, ""},
		{"PUT", "ada@example.com", string(key), 204, ""},
	} {
		if res, body := f.request(test.method, "/jmap/openpgp/"+test.address, test.body); res.StatusCode != test.want || !strings.Contains(body, test.says) {
			t.Errorf("%s %s: %s %s", test.method, test.address, res.Status, body)
		}
	}

	res, published := f.request("GET", "/jmap/openpgp/ada@example.com", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(published, "<ada@example.com>") || strings.Contains(published, "example.org") {
		t.Errorf("the key of ada: %s %q", res.Status, published)
	}
	for _, test := range []struct {
		host, path string
		want       int
	}{
		{"openpgpkey.example.com", found, 200},
		{"openpgpkey.example.com", strings.Replace(found, "example.com", "Example.COM", 1), 200},
		{"example.com:443", "/.well-known/openpgpkey/hu/" + hash, 200},
		{"example.org", "/.well-known/openpgpkey/hu/" + hash, 404},
		{"openpgpkey.example.org", strings.Replace(found, "example.com", "example.org", 1), 404},
		{"openpgpkey.example.com", strings.Replace(found, "huin", "yyyy", 1), 404},
		{"openpgpkey.example.com", "/.well-known/openpgpkey/example.com/hu/ada", 404},
		{"openpgpkey.example.com", "/.well-known/openpgpkey/example.com/", 404},
		{"openpgpkey.example.com", "/.well-known/openpgpkey/example.com/policy", 200},
		{"example.com", "/.well-known/openpgpkey/policy", 200},
	} {
		status, body := everybody(test.host, test.path)
		if status != test.want || status == 200 && !strings.HasSuffix(test.path, "policy") && body != published {
			t.Errorf("%s%s: %d %q", test.host, test.path, status, body)
		}
	}

	if res, _ := f.request("DELETE", "/jmap/openpgp/ada@example.com", ""); res.StatusCode != http.StatusNoContent {
		t.Error("removing:", res.Status)
	}
	if status, _ := everybody("openpgpkey.example.com", found); status != http.StatusNotFound {
		t.Errorf("after removing: %d", status)
	}
}

func TestRequestErrors(t *testing.T) {
	f := newFixture(t)
	const using = `"using": ["urn:ietf:params:jmap:core"]`
	for body, want := range map[string]string{
		`{`:                 "notJSON",
		"{\"a\": \"\xff\"}": "notJSON",
		`[]`:                "notRequest",
		`{` + using + `}`:   "notRequest",
		`{` + using + `, "methodCalls": [["Core/echo", {}]]}`:                                                           "notRequest",
		`{` + using + `, "methodCalls": [["Core/echo", [], "a"]]}`:                                                      "notRequest",
		`{"using": ["urn:example:other"], "methodCalls": []}`:                                                           "unknownCapability",
		`{` + using + `, "methodCalls": [` + strings.Repeat(`["Core/echo", {}, "a"],`, 64) + `["Core/echo", {}, "a"]]}`: "limit",
		`{"a": "` + strings.Repeat("x", maxSizeRequest) + `"}`:                                                          "limit",
	} {
		res, answer := f.request("POST", "/jmap/api", body)
		if _, different := differs(answer, `{"type": "urn:ietf:params:jmap:error:`+want+`", "status": 400}`); different || res.StatusCode != 400 ||
			res.Header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%.80s: %s %s, want %s", body, res.Status, answer, want)
		}
	}
	if _, answer := f.request("POST", "/jmap/api", `{`+using+`, "methodCalls": []}`, "Content-Type", "text/plain"); !strings.Contains(answer, "notJSON") {
		t.Error(answer)
	}
	// Only what was asked for in using.
	_, answer := f.request("POST", "/jmap/api", `{`+using+`, "methodCalls": [["Mailbox/get", {"accountId": "a1"}, "x"], ["Core/echo", {"b": 1, "a": "<é>"}, "y"]], "createdIds": {"k": "f1"}}`)
	if !strings.HasPrefix(answer, `{"methodResponses":[["error",{"type":"unknownMethod"},"x"],["Core/echo",{"b":1,"a":"<é>"},"y"]],"createdIds":{"k":"f1"},"sessionState":"`) {
		t.Error(answer)
	}
}

func TestMethodErrors(t *testing.T) {
	f := newFixture(t)
	for _, test := range [][3]string{
		{"Email/nothing", `{"accountId": "a1"}`, "unknownMethod"},
		{"Mailbox/get", `{}`, "invalidArguments"},
		{"Mailbox/get", `{"accountId": "a2"}`, "accountNotFound"},
		{"Mailbox/get", `{"accountId": 1}`, "invalidArguments"},
		{"Mailbox/get", `{"accountId": "a1", "idz": []}`, "invalidArguments"},
		{"Mailbox/get", `{"accountId": "a1", "properties": ["nme"]}`, "invalidArguments"},
		{"Mailbox/get", `{"accountId": "a1", "ids": [], "#ids": {"resultOf": "c0", "name": "a", "path": "/ids"}}`, "invalidArguments"},
		{"Mailbox/get", `{"accountId": "a1", "#ids": {"resultOf": "nothing", "name": "a", "path": "/ids"}}`, "invalidResultReference"},
		{"Mailbox/changes", `{"accountId": "a1"}`, "invalidArguments"},
		{"Mailbox/changes", `{"accountId": "a1", "sinceState": "1", "maxChanges": 0}`, "invalidArguments"},
		{"Mailbox/changes", `{"accountId": "a1", "sinceState": "999"}`, "cannotCalculateChanges"},
		{"Mailbox/changes", `{"accountId": "a1", "sinceState": "x"}`, "cannotCalculateChanges"},
		{"Email/queryChanges", `{"accountId": "a1"}`, "invalidArguments"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "1", "maxChanges": 0}`, "invalidArguments"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "x"}`, "cannotCalculateChanges"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "999"}`, "cannotCalculateChanges"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "1-1-0"}`, "cannotCalculateChanges"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "1", "filter": {"color": "x"}}`, "unsupportedFilter"},
		{"Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "1", "sort": [{"property": "color"}]}`, "unsupportedSort"},
		{"Mailbox/queryChanges", `{"accountId": "a1"}`, "invalidArguments"},
		{"Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "999"}`, "cannotCalculateChanges"},
		{"Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "1-1-0"}`, "cannotCalculateChanges"},
		{"Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "0", "maxChanges": 2}`, "tooManyChanges"},
		{"Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "1", "filter": {"color": "x"}}`, "unsupportedFilter"},
		{"Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "1", "sort": [{"property": "color"}]}`, "unsupportedSort"},
		{"Email/get", `{"accountId": "a1", "properties": ["header:From:asDate"]}`, "invalidArguments"},
		{"Email/get", `{"accountId": "a1", "properties": ["header:From:asRaw:any"]}`, "invalidArguments"},
		{"Email/get", `{"accountId": "a1", "bodyProperties": ["color"]}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"color": "x"}}`, "unsupportedFilter"},
		{"Email/query", `{"accountId": "a1", "filter": {"header": []}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"header": ["a", "b", "c"]}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"header": "a"}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"operator": "XOR", "conditions": []}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"before": "yesterday"}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "filter": {"minSize": "a"}}`, "invalidArguments"},
		{"Email/query", `{"accountId": "a1", "sort": [{"property": "color"}]}`, "unsupportedSort"},
		{"Email/query", `{"accountId": "a1", "sort": [{"property": "subject", "collation": "i;other"}]}`, "unsupportedSort"},
		{"Email/query", `{"accountId": "a1", "anchor": "m999"}`, "anchorNotFound"},
		{"Email/query", `{"accountId": "a1", "limit": -1}`, "invalidArguments"},
		{"Thread/get", `{"accountId": "a1", "ids": ["t1"` + strings.Repeat(`, "t1"`, 500) + `]}`, "requestTooLarge"},
	} {
		f.one(test[0], test[1], `error {"type": "`+test[2]+`"}`)
	}
}

func TestMailboxes(t *testing.T) {
	f := newFixture(t)
	work, err := f.store.AddMailbox(f.ctx, 1, store.NewMailbox{Name: "Work", SortOrder: 10, NotSubscribed: true})
	if err != nil {
		t.Fatal(err)
	}
	deep, err := f.store.AddMailbox(f.ctx, 1, store.NewMailbox{Name: "Archive", Parent: work, SortOrder: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.roles["work"], f.roles["deep"] = formatID('f', work), formatID('f', deep)
	before := f.one("Mailbox/get", `{"accountId": "a1", "ids": ["$deep", "f999", "$work", "$deep", "nonsense"]}`, `Mailbox/get {"accountId": "a1",
		"list": [{"id": "$deep", "name": "Archive", "parentId": "$work", "role": null, "sortOrder": 1, "totalEmails": 0, "unreadEmails": 0, "totalThreads": 0,
			"unreadThreads": 0, "isSubscribed": true, "myRights": {"mayReadItems": true, "mayDelete": true}}, {"id": "$work", "parentId": null, "isSubscribed": false}],
		"notFound": ["f999", "nonsense"]}`)
	f.one("Mailbox/query", `{"accountId": "a1", "filter": {"hasAnyRole": true}, "sort": [{"property": "name", "isAscending": false}], "limit": 2, "calculateTotal": true}`,
		`Mailbox/query {"ids": ["$trash", "$sent"], "total": 6, "position": 0, "canCalculateChanges": true}`)
	f.one("Mailbox/query", `{"accountId": "a1", "filter": {"role": "inbox"}}`, `Mailbox/query {"ids": ["$inbox"]}`)
	f.one("Mailbox/query", `{"accountId": "a1", "filter": {"parentId": null, "role": null}}`, `Mailbox/query {"ids": ["$work"]}`)
	f.one("Mailbox/query", `{"accountId": "a1", "filter": {"operator": "OR", "conditions": [{"name": "RCHIV"}, {"isSubscribed": false}]}, "sort": [{"property": "sortOrder"}], "sortAsTree": true, "anchor": "$work", "anchorOffset": 1}`,
		`Mailbox/query {"ids": ["$deep"], "position": 2}`)
	f.one("Mailbox/query", `{"accountId": "a1", "filter": {"name": "archive"}, "filterAsTree": true}`, `Mailbox/query {"ids": ["$archive"]}`)

	f.deliver("Subject: a\n\n")
	since := before["state"].(string)
	f.one("Mailbox/changes", `{"accountId": "a1", "sinceState": "`+since+`"}`,
		`Mailbox/changes {"oldState": "`+since+`", "hasMoreChanges": false, "created": [], "updated": ["$inbox"], "destroyed": [],
		"updatedProperties": ["totalEmails", "unreadEmails", "totalThreads", "unreadThreads"]}`)
	f.one("Mailbox/get", `{"accountId": "a1", "ids": ["$inbox"], "properties": ["unreadThreads", "totalEmails"]}`,
		`Mailbox/get {"list": [{"id": "$inbox", "unreadThreads": 1, "totalEmails": 1}]}`)
}

// What a client does to show a mailbox, in one request.
func TestFirstScreen(t *testing.T) {
	f := newFixture(t)
	first := f.deliver("From: Ada <ada@example.org>\nSubject: Lunch\nMessage-ID: <1@x>\n\nAt noon?\n")
	other := f.deliver("From: bob@example.org\nSubject: Dinner\nMessage-ID: <2@x>\n\n")
	second := f.deliver("From: Grace <grace@example.org>\nSubject: Re: Lunch\nMessage-ID: <3@x>\nIn-Reply-To: <1@x>\n\nYes!\n")
	answers := f.call(
		"Email/query", `{"accountId": "a1", "filter": {"inMailbox": "$inbox"}, "sort": [{"property": "receivedAt", "isAscending": false}], "collapseThreads": true, "limit": 10, "calculateTotal": true}`,
		"Email/get", `{"accountId": "a1", "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}, "properties": ["threadId"]}`,
		"Thread/get", `{"accountId": "a1", "#ids": {"resultOf": "c1", "name": "Email/get", "path": "/list/*/threadId"}}`,
		"Email/get", `{"accountId": "a1", "#ids": {"resultOf": "c2", "name": "Thread/get", "path": "/list/*/emailIds"}, "properties": ["from", "subject", "preview", "receivedAt", "keywords", "mailboxIds"]}`,
	)
	for i, want := range []string{
		"Email/query", `{"ids": ["` + second + `", "` + other + `"], "total": 2, "position": 0}`,
		"Email/get", `{"list": [{"id": "` + second + `"}, {"id": "` + other + `"}], "notFound": []}`,
		"Thread/get", `{"list": [{"emailIds": ["` + first + `", "` + second + `"]}, {"emailIds": ["` + other + `"]}]}`,
		"Email/get", `{"list": [{"id": "` + first + `", "from": [{"name": "Ada", "email": "ada@example.org"}], "subject": "Lunch", "preview": "At noon?",
			"receivedAt": "2026-12-15T12:01:00Z", "keywords": {}, "mailboxIds": {"$inbox": true}},
			{"id": "` + second + `", "preview": "Yes!"}, {"id": "` + other + `", "from": [{"name": null, "email": "bob@example.org"}], "preview": ""}]}`,
	} {
		if i%2 == 0 && answers[i] != want {
			t.Fatalf("answer %d is %s %s", i/2, answers[i], answers[i+1])
		}
		if i%2 == 1 {
			if path, different := differs(answers[i], f.fill(want)); different {
				t.Errorf("answer %d: %s differs: %s", i/2, path, answers[i])
			}
		}
	}
}

const fullMessage = `Received: from a
Received: from b
From: =?utf-8?q?Zo=C3=AB?= <zoe@example.org>
To: Friends: ada@example.com, Grace <grace@example.com>;, bob@example.com
Subject: =?utf-8?q?caf=C3=A9?=
 in the morning
Date: Tue, 15 Dec 2026 09:00:00 +0100
Message-ID: <1@example.org>
List-Unsubscribe: <https://example.org/u?a=1>, <mailto:u@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=m

--m
Content-Type: multipart/alternative; boundary=a

--a
Content-Type: text/plain; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

caf=E9 is=
 open
second line
--a
Content-Type: text/html; charset=utf-8
X-Color: red

<p>café <b>is open</b></p>
--a--
--m
Content-Type: application/pdf; name="menu.pdf"
Content-Disposition: attachment; filename="menu é.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK
--m--
`

func TestEmailGet(t *testing.T) {
	f := newFixture(t)
	id := f.deliver(fullMessage)
	ids := `{"accountId": "a1", "ids": ["` + id + `"], `
	f.one("Email/get", `{"accountId": "a1", "ids": ["`+id+`", "m999"]}`, `Email/get {"notFound": ["m999"], "list": [{
		"id": "`+id+`", "threadId": "t2", "mailboxIds": {"$inbox": true}, "keywords": {}, "receivedAt": "2026-12-15T12:01:00Z",
		"messageId": ["1@example.org"], "inReplyTo": null, "references": null, "sender": null, "from": [{"name": "Zoë", "email": "zoe@example.org"}],
		"to": [{"name": null, "email": "ada@example.com"}, {"name": "Grace", "email": "grace@example.com"}, {"name": null, "email": "bob@example.com"}],
		"cc": null, "bcc": null, "replyTo": null, "subject": "café in the morning", "sentAt": "2026-12-15T09:00:00+01:00", "hasAttachment": true,
		"preview": "café is open second line", "bodyValues": {},
		"textBody": [{"partId": "1", "type": "text/plain", "charset": "iso-8859-1", "size": 25, "name": null, "disposition": null, "cid": null, "language": null, "location": null}],
		"htmlBody": [{"partId": "2", "type": "text/html"}],
		"attachments": [{"partId": "3", "type": "application/pdf", "name": "menu é.pdf", "size": 9, "charset": null, "disposition": "attachment"}]}]}`)
	f.one("Email/get", ids+`"properties": ["bodyValues"], "fetchTextBodyValues": true}`,
		`Email/get {"list": [{"bodyValues": {"1": {"value": "café is open\nsecond line", "isEncodingProblem": false, "isTruncated": false}}}]}`)
	f.one("Email/get", ids+`"properties": ["bodyValues"], "fetchAllBodyValues": true, "maxBodyValueBytes": 4}`,
		`Email/get {"list": [{"bodyValues": {"1": {"value": "caf", "isEncodingProblem": false, "isTruncated": true}, "2": {"value": "<p>c", "isTruncated": true}}}]}`)
	f.one("Email/get", ids+`"properties": ["bodyValues"], "fetchHTMLBodyValues": true, "maxBodyValueBytes": 11}`,
		`Email/get {"list": [{"bodyValues": {"2": {"value": "<p>café ", "isTruncated": true}}}]}`)
	f.one("Email/get", ids+`"properties": ["bodyStructure"], "bodyProperties": ["partId", "type", "header:x-color:asText", "header:Content-Type"]}`,
		`Email/get {"list": [{"bodyStructure": {"partId": null, "type": "multipart/mixed", "header:x-color:asText": null, "subParts": [
			{"partId": null, "type": "multipart/alternative", "subParts": [
				{"partId": "1", "header:Content-Type": " text/plain; charset=iso-8859-1"}, {"partId": "2", "header:x-color:asText": "red"}]},
			{"partId": "3", "type": "application/pdf"}]}}]}`)
	f.one("Email/get", ids+`"properties": ["header:Subject", "header:subject:asText", "header:Received:all", "header:X:all", "header:X", "header:To:asAddresses",
			"header:To:asGroupedAddresses", "header:Message-ID:asMessageIds", "header:Date:asDate", "header:List-Unsubscribe:asURLs"]}`,
		`Email/get {"list": [{"header:Subject": " =?utf-8?q?caf=C3=A9?=\r\n in the morning", "header:subject:asText": "café in the morning",
			"header:Received:all": [" from a", " from b"], "header:X:all": [], "header:X": null,
			"header:To:asAddresses": [{"email": "ada@example.com"}, {"email": "grace@example.com"}, {"email": "bob@example.com"}],
			"header:To:asGroupedAddresses": [{"name": "Friends", "addresses": [{"email": "ada@example.com"}, {"name": "Grace"}]}, {"name": null, "addresses": [{"email": "bob@example.com"}]}],
			"header:Message-ID:asMessageIds": ["1@example.org"], "header:Date:asDate": "2026-12-15T09:00:00+01:00",
			"header:List-Unsubscribe:asURLs": ["https://example.org/u?a=1", "mailto:u@example.org"]}]}`)
	got := f.one("Email/get", ids+`"properties": ["headers"]}`, `Email/get {}`)
	if fields := got["list"].([]any)[0].(map[string]any)["headers"].([]any); len(fields) != 10 || fields[9].(map[string]any)["value"] != " multipart/mixed; boundary=m" {
		t.Errorf("headers: %v", fields)
	}
	// Nothing of grace, who has no messages.
	if _, body := f.request("POST", "/jmap/api", `{"using": ["urn:ietf:params:jmap:mail"], "methodCalls": [["Email/get", {"accountId": "a2", "ids": ["`+id+`"]}, "x"]]}`,
		"Authorization", "Basic Z3JhY2VAZXhhbXBsZS5jb206Z3JhY2UncyBwYXNzd29yZA=="); !strings.Contains(body, `"list":[],"notFound":["`+id+`"]`) {
		t.Error(body)
	}
}

func TestDownload(t *testing.T) {
	f := newFixture(t)
	id := f.deliver(fullMessage)
	got := f.one("Email/get", `{"accountId": "a1", "ids": ["`+id+`"], "properties": ["blobId", "size", "attachments", "htmlBody"]}`, `Email/get {}`)
	email := got["list"].([]any)[0].(map[string]any)
	part := func(list string) string {
		return email[list].([]any)[0].(map[string]any)["blobId"].(string)
	}
	whole := email["blobId"].(string)

	res, body := f.request("GET", "/jmap/download/a1/"+whole+"/mail.eml?type=message/rfc822", "")
	if body != strings.ReplaceAll(fullMessage, "\n", "\r\n") || res.Header.Get("Content-Type") != "message/rfc822" ||
		res.Header.Get("Content-Disposition") != "attachment; filename=mail.eml" || res.ContentLength != int64(email["size"].(float64)) {
		t.Errorf("%s %v", res.Status, res.Header)
	}
	res, body = f.request("GET", "/jmap/download/a1/"+part("attachments")+"/menu%20%C3%A9%2F2.pdf?type=application/pdf", "")
	if body != "%PDF-1.4\n" || res.Header.Get("Content-Disposition") != "attachment; filename*=utf-8''menu%20%C3%A9%2F2.pdf" {
		t.Errorf("%q %v", body, res.Header)
	}
	res, body = f.request("GET", "/jmap/download/a1/"+part("htmlBody")+"/x?type=nonsense", "", "Range", "bytes=0-2")
	if body != "<p>" || res.StatusCode != 206 || res.Header.Get("Content-Type") != "application/octet-stream" || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("%s %q %v", res.Status, body, res.Header)
	}
	for _, path := range []string{
		"a2/" + whole, "a1/b00", "a1/b" + strings.Repeat("0", 64), "a1/x", "a1/p" + whole[1:] + "-0-99999999-n", "a1/p" + whole[1:] + "-9-2-n", "a1/p" + whole[1:] + "-0-2-x",
	} {
		if res, _ := f.request("GET", "/jmap/download/"+path+"/x", ""); res.StatusCode != 404 {
			t.Errorf("%s: %s", path, res.Status)
		}
	}
	if res, _ := f.request("GET", "/jmap/download/a2/"+whole+"/x", "", "Authorization", "Basic Z3JhY2VAZXhhbXBsZS5jb206Z3JhY2UncyBwYXNzd29yZA=="); res.StatusCode != 404 {
		t.Errorf("another account: %s", res.Status)
	}
}

func TestEmailQuery(t *testing.T) {
	f := newFixture(t)
	a := f.deliver("From: Zoe <z@example.org>\nSubject: Café & <b>more</b>\n\n")
	b := f.deliver("From: Ada <a@example.org>\nSubject: Other\n\n")
	query := func(args, want string) {
		t.Helper()
		f.one("Email/query", `{"accountId": "a1", `+args+`}`, `Email/query `+want)
	}
	query(`"limit": 5`, `{"ids": ["`+b+`", "`+a+`"], "position": 0, "canCalculateChanges": true}`)
	query(`"limit": 50000`, `{"limit": 10000}`)
	query(`"filter": null`, `{"limit": 10000}`)
	query(`"sort": [{"property": "from", "isAscending": false}], "position": -1`, `{"ids": ["`+b+`"], "position": 1}`)
	query(`"filter": {"operator": "AND", "conditions": [{"inMailbox": "$inbox"}, {"operator": "NOT", "conditions": [{"from": "zoe"}]}]}, "calculateTotal": true`,
		`{"ids": ["`+b+`"], "total": 1}`)
	query(`"filter": {"inMailbox": "f999"}, "calculateTotal": true`, `{"ids": [], "total": 0}`)
	query(`"filter": {"inMailbox": "x"}`, `{"ids": []}`)
	query(`"filter": {"inMailboxOtherThan": ["$inbox"]}`, `{"ids": []}`)
	query(`"filter": {"after": "2026-12-15T12:02:00Z"}`, `{"ids": ["`+b+`"]}`)
	query(`"anchor": "`+b+`", "anchorOffset": 1`, `{"ids": ["`+a+`"], "position": 1}`)

	f.one("SearchSnippet/get", `{"accountId": "a1", "filter": {"text": "cafe MORE"}, "emailIds": ["`+a+`", "`+b+`", "m999"]}`,
		`SearchSnippet/get {"list": [{"emailId": "`+a+`", "subject": "<mark>Café</mark> &amp; &lt;b&gt;<mark>more</mark>&lt;/b&gt;", "preview": null},
		{"emailId": "`+b+`", "subject": null, "preview": null}], "notFound": ["m999"]}`)

	// In the text, also that of a page, and in the header.
	c := f.deliver("From: Bob <b@example.org>\nX-Color: Dark red\nContent-Type: text/html\n\n<p>The <i>menu</i> &lt;of\nthe day&gt; is at the Café.</p><style>zoe</style>")
	query(`"filter": {"body": "menu cafe"}`, `{"ids": ["`+c+`"]}`)
	query(`"filter": {"body": "\"of the day\""}`, `{"ids": ["`+c+`"]}`)
	query(`"filter": {"body": "\"day the\""}`, `{"ids": []}`)
	query(`"filter": {"body": "zoe"}`, `{"ids": []}`)
	query(`"filter": {"text": "zoe"}`, `{"ids": ["`+a+`"]}`)
	query(`"filter": {"text": "menu bob"}`, `{"ids": ["`+c+`"]}`)
	query(`"filter": {"text": "cafe"}, "calculateTotal": true`, `{"ids": ["`+c+`", "`+a+`"], "total": 2}`)
	query(`"filter": {"text": "x-color"}`, `{"ids": []}`)
	query(`"filter": {"header": ["x-color"]}`, `{"ids": ["`+c+`"]}`)
	query(`"filter": {"header": ["X-Color", "RED"]}`, `{"ids": ["`+c+`"]}`)
	query(`"filter": {"header": ["X-Color", "blue"]}`, `{"ids": []}`)
	query(`"filter": {"operator": "NOT", "conditions": [{"header": ["Subject"]}]}`, `{"ids": ["`+c+`"]}`)
	f.one("SearchSnippet/get", `{"accountId": "a1", "filter": {"operator": "OR", "conditions": [{"text": "cafe"}, {"body": "\"the day\""}]}, "emailIds": ["`+a+`", "`+c+`"]}`,
		`SearchSnippet/get {"list": [{"emailId": "`+a+`", "subject": "<mark>Café</mark> &amp; &lt;b&gt;more&lt;/b&gt;", "preview": null},
		{"emailId": "`+c+`", "subject": null, "preview": "The menu &lt;of <mark>the day</mark>&gt; is at the <mark>Café</mark>."}], "notFound": null}`)
}

func TestEmailQueryChanges(t *testing.T) {
	f := newFixture(t)
	query := `{"accountId": "a1", "filter": {"inMailbox": "$inbox"}, "collapseThreads": true`
	state := func() string { return f.one("Email/query", query+"}", `Email/query {}`)["queryState"].(string) }
	a := f.deliver("Subject: a\nMessage-ID: <a>\n\n")
	start := state()
	f.one("Email/queryChanges", query+`, "sinceQueryState": "`+start+`"}`, `Email/queryChanges {"accountId": "a1", "oldQueryState": "`+start+`", "newQueryState": "`+start+`", "removed": [], "added": []}`)
	b := f.deliver("Subject: b\n\n")
	c := f.deliver("Subject: Re: a\nReferences: <a>\n\n")
	now := state()
	f.one("Email/queryChanges", query+`, "sinceQueryState": "`+start+`", "calculateTotal": true, "maxChanges": 3}`,
		`Email/queryChanges {"oldQueryState": "`+start+`", "newQueryState": "`+now+`", "total": 2, "removed": ["`+a+`"], "added": [{"id": "`+c+`", "index": 0}, {"id": "`+b+`", "index": 1}]}`)
	f.one("Email/queryChanges", query+`, "sinceQueryState": "`+start+`", "maxChanges": 2}`, `error {"type": "tooManyChanges"}`)
	// Without threads nothing goes away, and what comes after the last one is left out.
	f.one("Email/queryChanges", `{"accountId": "a1", "sinceQueryState": "`+start+`", "upToId": "`+c+`"}`, `Email/queryChanges {"removed": [], "added": [{"id": "`+c+`", "index": 0}]}`)
	if answer := f.one("Email/queryChanges", query+`, "sinceQueryState": "`+now+`"}`, `Email/queryChanges {}`); answer["total"] != nil {
		t.Errorf("a total that nobody asked for: %v", answer)
	}
}

// TestMailboxQueryChanges does all kinds of things with mailboxes, and has a client with an old
// list get the new one out of the changes.
func TestMailboxQueryChanges(t *testing.T) {
	f := newFixture(t)
	random := rand.New(rand.NewPCG(9, 10))
	queries := []string{`"filter": null`, `"sort": [{"property": "name"}]`, `"sort": [{"property": "name", "isAscending": false}], "sortAsTree": true`, `"filter": {"name": "b"}`,
		`"filter": {"isSubscribed": true}, "filterAsTree": true, "sort": [{"property": "sortOrder"}, {"property": "name"}], "sortAsTree": true`, `"filter": {"isSubscribed": true}, "filterAsTree": true`}
	type result struct {
		state string
		ids   []any
	}
	ask := func(query string) result {
		answer := f.one("Mailbox/query", `{"accountId": "a1", `+query+`}`, `Mailbox/query {"canCalculateChanges": true}`)
		return result{answer["queryState"].(string), answer["ids"].([]any)}
	}
	results := map[string][]result{}
	for step := range 40 {
		list, err := f.store.Mailboxes(f.ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := list[random.IntN(len(list))]
		name, order, subscribed, parent := fmt.Sprintf("%c%d", 'a'+rune(random.IntN(3)), step), uint32(random.IntN(4)), random.IntN(3) > 0, uint64(0)
		if random.IntN(3) > 0 {
			parent = list[random.IntN(len(list))].ID
		}
		switch random.IntN(6) {
		case 0, 1:
			_, err = f.store.AddMailbox(f.ctx, 1, store.NewMailbox{Name: name, Parent: parent, SortOrder: order, NotSubscribed: !subscribed})
		case 2:
			err = f.store.UpdateMailbox(f.ctx, 1, m.ID, store.MailboxUpdate{Name: &name, SortOrder: &order, IsSubscribed: &subscribed})
		case 3:
			err = f.store.UpdateMailbox(f.ctx, 1, m.ID, store.MailboxUpdate{Parent: &parent})
		case 4:
			err = f.store.DestroyMailbox(f.ctx, 1, m.ID, true)
		case 5:
			f.deliver("Subject: a\n\n")
		}
		if err != nil {
			t.Log(step, err) // for example a mailbox in itself
		}
		for _, query := range queries {
			now := ask(query)
			results[query] = append(results[query], now)
			for _, old := range results[query][max(0, len(results[query])-6):] {
				answer := f.one("Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "`+old.state+`", "calculateTotal": true, `+query+`}`, `Mailbox/queryChanges {"oldQueryState": "`+old.state+`", "newQueryState": "`+now.state+`"}`)
				removed := answer["removed"].([]any)
				got := slices.DeleteFunc(slices.Clone(old.ids), func(id any) bool { return slices.Contains(removed, id) })
				for _, a := range answer["added"].([]any) {
					a := a.(map[string]any)
					if index := int(a["index"].(float64)); index <= len(got) {
						got = slices.Insert(got, index, a["id"])
					}
				}
				if !slices.Equal(got, now.ids) || int(answer["total"].(float64)) != len(now.ids) {
					t.Fatalf("step %d, %s: %v and then %v\nis  %v\nnot %v", step, query, old.ids, answer, got, now.ids)
				}
			}
		}
	}
	// New messages change no list of mailboxes.
	old := ask(queries[0])
	f.deliver("Subject: a\n\n")
	f.one("Mailbox/queryChanges", `{"accountId": "a1", "sinceQueryState": "`+old.state+`"}`, `Mailbox/queryChanges {"removed": [], "added": []}`)
}

func TestExcerpt(t *testing.T) {
	long := strings.Repeat("word and ", 100)
	for _, test := range []struct {
		text, want string
		words      []string
	}{
		{"", "", []string{"a"}},
		{"a b", "", []string{"c", ""}},
		{"one\n\ntwo  three", "one <mark>two</mark> three", []string{"two"}},
		{long + "here" + long, "", []string{"nowhere"}},
		{long + "here <" + long, "and word and word and word and word and word and word and <mark>here</mark> &lt;word and", []string{"here"}},
		{strings.Repeat("é", 500) + "x", strings.Repeat("é", 30) + "<mark>x</mark>", []string{"x"}},
		{strings.Repeat("&", 300) + "x", "", []string{"&x"}},
	} {
		got, _ := excerpt(test.text, test.words).(string)
		if !strings.HasPrefix(got, test.want) || test.want == "" && got != "" || len(got) > maxExcerpt {
			t.Errorf("%.20q %q: %q", test.text, test.words, got)
		}
	}
	// Whatever is in the text, it is not too long and what is marked is the word.
	random := rand.New(rand.NewPCG(1, 2))
	letters := []rune("ab é&<東\n\"")
	for range 3000 {
		var b strings.Builder
		for range random.IntN(600) {
			b.WriteRune(letters[random.IntN(len(letters))])
		}
		text := b.String()
		word := []string{"a", "ab", "e", "é&", "東東", "aaaaa", "a e"}[random.IntN(7)]
		got, ok := excerpt(text, []string{store.Fold(word)}).(string)
		there := strings.Contains(store.Fold(strings.Join(strings.Fields(text), " ")), store.Fold(word))
		if ok != there || len(got) > maxExcerpt || !utf8.ValidString(got) {
			t.Fatalf("%q in %q: %q", word, text, got)
		}
		if ok {
			_, rest, _ := strings.Cut(got, "<mark>")
			marked, _, _ := strings.Cut(rest, "</mark>")
			if !strings.Contains(store.Fold(html.UnescapeString(marked)), store.Fold(word)) {
				t.Fatalf("%q in %q marks %q", word, text, marked)
			}
		}
	}
}

func TestEmailChanges(t *testing.T) {
	f := newFixture(t)
	a := f.deliver("Subject: a\n\n")
	state := f.one("Email/get", `{"accountId": "a1", "ids": []}`, `Email/get {"list": []}`)["state"].(string)
	b := f.deliver("Subject: b\n\n")
	number, _ := parseID(emailPrefix, a)
	if _, err := f.store.DestroyMessages(f.ctx, 1, []uint64{number}); err != nil {
		t.Fatal(err)
	}
	got := f.one("Email/changes", `{"accountId": "a1", "sinceState": "`+state+`", "maxChanges": 1}`, `Email/changes {"created": [], "destroyed": ["`+a+`"], "hasMoreChanges": true}`)
	f.one("Email/changes", `{"accountId": "a1", "sinceState": "`+got["newState"].(string)+`"}`, `Email/changes {"created": ["`+b+`"], "updated": [], "destroyed": [], "hasMoreChanges": false}`)
	f.one("Thread/changes", `{"accountId": "a1", "sinceState": "`+state+`"}`, `Thread/changes {"created": ["t3"], "updated": [], "destroyed": ["t2"]}`)
}

func TestCompression(t *testing.T) {
	f := newFixture(t)
	res, body := f.request("POST", "/jmap/api", `{"using": ["urn:ietf:params:jmap:mail"], "methodCalls": [["Mailbox/get", {"accountId": "a1"}, "x"]]}`, "Accept-Encoding", "gzip")
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("%v", res.Header)
	}
	z, err := gzip.NewReader(bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if text, err := io.ReadAll(z); err != nil || !json.Valid(text) {
		t.Errorf("%v: %s", err, text)
	}
}
