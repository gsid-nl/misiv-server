// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package tlsreport

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// fakeDNS has TXT records. One with nothing does not answer.
type fakeDNS struct {
	mu      sync.Mutex
	records map[string][]string
	asked   int
}

func (d *fakeDNS) TXT(_ context.Context, name string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	list, ok := d.records[name]
	if !ok {
		return nil, mx.ErrNoName
	}
	if len(list) == 0 {
		return nil, errors.New("no answer")
	}
	return list, nil
}

func TestParseRecords(t *testing.T) {
	for _, test := range []struct {
		records []string
		want    string
	}{
		{nil, ""},
		{[]string{"v=spf1 -all"}, ""},
		{[]string{"v=TLSRPTv1; rua=mailto:tls@example.org"}, "mailto:tls@example.org"},
		{[]string{"other", "v=TLSRPTv1;rua=mailto:a@example.org , https://example.org/tls;"}, "mailto:a@example.org https://example.org/tls"},
		{[]string{"v=TLSRPTv1; new=1; rua=https://example.org/"}, "https://example.org/"},
		{[]string{"v=TLSRPTv1; rua=mailto:a@example.org", "v=TLSRPTv1; rua=mailto:b@example.org"}, ""},
		{[]string{"v=TLSRPTv12; rua=mailto:a@example.org"}, ""},
		{[]string{"v=TLSRPTv1"}, ""},
		{[]string{"v=TLSRPTv1; rua="}, ""},
		{[]string{"v=TLSRPTv1; rua=http://example.org/,ftp://example.org/,tls@example.org,mailto:,https:"}, ""},
		{[]string{"v=TLSRPTv1; rua=" + strings.Repeat("mailto:a@example.org,", 100)}, strings.TrimSpace(strings.Repeat("mailto:a@example.org ", maxDestinations))},
	} {
		var got []string
		for _, u := range parseRecords(test.records) {
			got = append(got, u.String())
		}
		if strings.Join(got, " ") != test.want {
			t.Errorf("%q: got %q", test.records, got)
		}
	}
}

// kept is a database that can be away.
type kept struct {
	list []store.TLSResult
	away error
}

func (k *kept) AddTLSResults(_ context.Context, list []store.TLSResult) error {
	if k.away == nil {
		k.list = append(k.list, list...)
	}
	return k.away
}

func TestCollector(t *testing.T) {
	dns := &fakeDNS{records: map[string][]string{"_smtp._tls.example.org": {"v=TLSRPTv1; rua=mailto:a@example.org"}, "_smtp._tls.broken.example": {}}}
	k := &kept{away: errors.New("the database is away")}
	c := NewCollector("mx.example.com", dns, k, slog.New(slog.DiscardHandler))
	now := time.Date(2026, 12, 16, 23, 59, 59, 0, time.UTC)
	c.now = func() time.Time { return now }
	good := mx.Result{Domain: "example.org", Policy: mx.NoPolicy}
	bad := good
	bad.Failure, bad.Server = "certificate-expired", "mx.example.org"
	var adding sync.WaitGroup
	for range 10 {
		adding.Go(func() {
			c.Add(good)
			c.Add(mx.Result{Domain: "silent.example", Policy: mx.NoPolicy})
			c.Add(mx.Result{Domain: "broken.example", Policy: mx.NoPolicy})
		})
	}
	adding.Wait()
	c.Add(bad)
	c.flush(t.Context(), true)
	now = now.Add(time.Second)
	c.Add(good)
	k.away = nil
	c.flush(t.Context(), true)
	var got []string
	for _, r := range k.list {
		var detail mx.Result
		if err := json.Unmarshal(r.Detail, &detail); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %s %d", r.Day.Format(time.DateOnly), r.Domain, detail.Failure, r.Sessions))
		if after := r.SendAt.Sub(r.Day) - 24*time.Hour; after < firstReport || after > firstReport+spread {
			t.Errorf("the report goes %s after the day", after)
		}
	}
	// Nobody knows whether broken.example wants one, and silent.example does not.
	want := []string{"2026-12-16 broken.example  10", "2026-12-16 example.org certificate-expired 1", "2026-12-16 example.org  10", "2026-12-17 example.org  1"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %q, expected %q", got, want)
	}

	// DNS is asked once an hour, and not at the end.
	dns.asked = 0
	c.Add(good)
	c.flush(t.Context(), true)
	if dns.asked != 0 {
		t.Errorf("DNS was asked %d times again", dns.asked)
	}
	k.list = nil
	now = now.Add(askAgain)
	c.Add(good)
	c.Add(mx.Result{Domain: "new.example", Policy: mx.NoPolicy})
	ctx, stop := context.WithCancel(t.Context())
	stop()
	c.Run(ctx)
	if len(k.list) != 2 || dns.asked != 0 {
		t.Errorf("at the end it stored %d, and asked DNS %d times", len(k.list), dns.asked)
	}

	// After an hour it hears that the domain wants none any more, or does again.
	known := dns.records["_smtp._tls.example.org"]
	for i, records := range [][]string{{"other"}, known} {
		k.list, dns.records["_smtp._tls.example.org"] = nil, records
		now = now.Add(askAgain)
		c.Add(good)
		if c.flush(t.Context(), true); len(k.list) != i {
			t.Errorf("with %q it stored %d", records, len(k.list))
		}
	}

	// What somebody else puts in a policy does not fill the database.
	k.list = nil
	c.Add(mx.Result{Domain: "example.org", Policy: mx.PolicySTS, Rules: slices.Repeat([]string{strings.Repeat("x", 1000)}, 60)})
	for i := range maxResults + 10 {
		c.Add(mx.Result{Domain: "example.org", Policy: mx.NoPolicy, Reason: fmt.Sprint(i)})
	}
	c.flush(t.Context(), true)
	if len(k.list) != maxResults {
		t.Errorf("stored %d", len(k.list))
	}
	for _, r := range k.list {
		if len(r.Detail) > maxRules+1000 {
			t.Errorf("stored %d bytes", len(r.Detail))
		}
	}
}

// waiting keeps the queue empty: the messages are read from the database.
type waiting struct{}

func (waiting) Add(context.Context, []store.Due) error { return nil }

func TestReporter(t *testing.T) {
	database := testdb.New(t)
	dir := t.TempDir()
	disk := testblobs.New(t, database, filepath.Join(dir, "blobs"))
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(database, disk, changes.NewHub())
	log := slog.New(slog.DiscardHandler)
	box := outbox.New(outbox.Options{Hostname: "mx.mail.example.com", Store: s, Queue: waiting{}, Spooler: spooler, Log: log})
	defer box.Close()
	through, err := queueworker.NewThrough(filepath.Join(dir, "queue"), s, box, log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })

	type post struct {
		kind    string
		content []byte
	}
	var posts []post
	status := http.StatusServiceUnavailable
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := io.ReadAll(r.Body)
		posts = append(posts, post{r.Method + " " + r.URL.Path + " " + r.Header.Get("Content-Type"), content})
		w.WriteHeader(status)
	}))
	defer site.Close()
	dns := &fakeDNS{records: map[string][]string{
		"_smtp._tls.example.org": {"v=TLSRPTv1; rua=mailto:tls%2Breports@example.org,mailto:b@example.net,mailto:wrong"},
		"_smtp._tls.example.net": {"v=TLSRPTv1; rua=" + site.URL + "/tls"},
		"_smtp._tls.example.edu": {},
	}}
	r := NewReporter(Options{Hostname: "mx.mail.example.com", Store: s, DNS: dns, Outbox: box, Spooler: spooler, Log: log, HTTP: site.Client()})
	yesterday := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	detail := func(r mx.Result) []byte {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sts := mx.Result{Policy: mx.PolicySTS, Rules: []string{"version: STSv1", "mode: testing"}, Hosts: []string{"*.example.org"}}
	bad := sts
	bad.Failure, bad.Reason, bad.Server, bad.To, bad.From = "validation-failure", "no", "mx1.example.org", "192.0.2.1", "192.0.2.2"
	add := func(domain string) {
		t.Helper()
		var list []store.TLSResult
		for i, r := range []mx.Result{sts, bad, {Policy: mx.NoPolicy}} {
			list = append(list, store.TLSResult{Day: yesterday, Domain: domain, Detail: detail(r), Sessions: uint32(i + 1), SendAt: time.Now().Add(-time.Minute)})
		}
		if err := s.AddTLSResults(t.Context(), list); err != nil {
			t.Fatal(err)
		}
	}
	// left is what is still to be reported.
	left := func() (domains string) {
		t.Helper()
		if err := database.QueryRow("SELECT COALESCE(" + db.DialectOf(database).GroupConcat("domain", "domain", ",", true) + ", '') FROM tls_results").Scan(&domains); err != nil {
			t.Fatal(err)
		}
		return domains
	}
	one := func(want bool) {
		t.Helper()
		if sent, err := r.One(t.Context()); err != nil || sent != want {
			t.Fatalf("there was one: %v, %v", sent, err)
		}
	}
	again := func() {
		t.Helper()
		if _, err := database.Exec("UPDATE tls_results SET send_at = ?", time.Now().Add(-time.Minute).UTC()); err != nil {
			t.Fatal(err)
		}
	}
	outgoing := func() (list []string) {
		t.Helper()
		rows, err := database.Query("SELECT CONCAT(sender, '|', flags, '|', (SELECT " + db.DialectOf(database).GroupConcat("r.address", "r.id", ",", false) + " FROM recipients r JOIN deliveries d ON d.id = r.delivery_id WHERE d.outgoing_id = o.id)), header, blob_hash FROM outgoing o ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var envelope, header string
			var hash []byte
			if err := rows.Scan(&envelope, &header, &hash); err != nil {
				t.Fatal(err)
			}
			file, err := s.OpenKnownBlob(t.Context(), blob.ID(hash))
			if err != nil {
				t.Fatal(err)
			}
			content, _ := io.ReadAll(file)
			file.Close()
			list = append(list, envelope, header+string(content))
		}
		return list
	}

	one(false)
	add("gone.example") // nobody wants it any more
	one(true)
	add("example.edu") // DNS does not answer
	one(true)
	one(false)
	if got := left(); got != "example.edu" {
		t.Errorf("left is %q", got)
	}
	add("example.net") // the website is down
	one(true)
	if got := left(); got != "example.edu,example.net" {
		t.Errorf("left is %q", got)
	}
	status = http.StatusCreated
	delete(dns.records, "_smtp._tls.example.edu")
	again()
	one(true)
	one(true)
	one(false)
	if got := left(); got != "" {
		t.Errorf("left is %q", got)
	}
	if len(posts) != 2 || posts[1].kind != "POST /tls application/tlsrpt+gzip" || !bytes.Equal(posts[0].content, posts[1].content) {
		t.Fatalf("got %d posts", len(posts))
	}
	check := func(content []byte, domain, submitter string) {
		t.Helper()
		z, err := gzip.NewReader(bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.NewDecoder(z).Decode(&got); err != nil {
			t.Fatal(err)
		}
		at := yesterday.Format(time.DateOnly)
		text := fmt.Sprintf(`{"organization-name": %[3]q, "contact-info": "postmaster@%[3]s", "report-id": "%[4]s.%[2]s@%[3]s",
			"date-range": {"start-datetime": "%[1]sT00:00:00Z", "end-datetime": "%[1]sT23:59:59Z"}, "policies": [
			{"policy": {"policy-type": "no-policy-found", "policy-domain": %[2]q}, "summary": {"total-successful-session-count": 3, "total-failure-session-count": 0}},
			{"policy": {"policy-type": "sts", "policy-string": ["version: STSv1", "mode: testing"], "policy-domain": %[2]q, "mx-host": ["*.example.org"]},
			 "summary": {"total-successful-session-count": 1, "total-failure-session-count": 2}, "failure-details": [{"result-type": "validation-failure",
			 "sending-mta-ip": "192.0.2.2", "receiving-mx-hostname": "mx1.example.org", "receiving-ip": "192.0.2.1", "failed-session-count": 2, "failure-reason-code": "no"}]}]}`,
			at, domain, submitter, yesterday.Format("20060102"))
		if err := json.Unmarshal([]byte(text), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, expected %v", got, want)
		}
	}
	check(posts[1].content, "example.net", "mx.mail.example.com")

	// By mail it needs a signature, and so a domain that is here.
	add("example.org")
	one(true)
	if got := outgoing(); len(got) > 0 || left() != "" {
		t.Errorf("without a key it sent %q", got)
	}
	keys, err := arc.GenerateKeys("example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddDomain(t.Context(), "example.com", keys...); err != nil {
		t.Fatal(err)
	}
	add("example.org")
	one(true)
	one(false)
	sent := outgoing()
	if len(sent) != 2 || left() != "" || sent[0] != fmt.Sprintf("|%d|tls+reports@example.org,b@example.net", store.AnyEncryption) {
		t.Fatalf("sent %q", sent)
	}
	header, body, _ := strings.Cut(sent[1], "\r\n\r\n")
	parsed, err := message.ParseHeader(strings.NewReader(header + "\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("<%s.example.org@example.com>", yesterday.Format("20060102"))
	for name, want := range map[string]string{
		"From": "Mail server <postmaster@example.com>", "To": "<tls+reports@example.org>, <b@example.net>", "Auto-Submitted": "auto-generated",
		"Subject":           "Report Domain: example.org Submitter: example.com Report-ID: " + id,
		"TLS-Report-Domain": "example.org", "TLS-Report-Submitter": "example.com",
	} {
		if got := parsed.All(name); len(got) != 1 || strings.Join(strings.Fields(got[0].Value()), " ") != want {
			t.Errorf("%s is %q, expected %q", name, got, want)
		}
	}
	signature := strings.ToLower(strings.Join(strings.Fields(parsed.All("DKIM-Signature")[0].Value()), ""))
	if !strings.Contains(signature, "d=example.com;") || !strings.Contains(signature, "tls-report-domain:tls-report-domain:tls-report-submitter:") {
		t.Errorf("the signature is %s", signature)
	}
	if len(parsed.All("Message-ID")) != 1 || len(parsed.All("Received")) != 1 {
		t.Errorf("the header is %s", header)
	}
	_, file, _ := strings.Cut(body, ".json.gz\"\r\n\r\n")
	file, _, _ = strings.Cut(file, "--")
	content, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file, "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	check(content, "example.org", "example.com")
	if !strings.Contains(body, "with encryption as it should be: 4, with a problem: 2") {
		t.Errorf("the text is %s", body)
	}
}
