// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/bayes"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocked"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdns"
)

func listed(list ...blocklist.Listing) func(*Options) {
	return func(o *Options) {
		o.Listed = func(context.Context, netip.Addr) []blocklist.Listing { return list }
	}
}

func TestBlocklist(t *testing.T) {
	f := newFixture(t, listed(blocklist.Listing{List: "junk.example"}, blocklist.Listing{List: "bl.example", Reason: "https://bl.example/127.0.0.1", Refuse: true}))
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<ada@example.com>", "550 5.7.1 127.0.0.1 is on the blocklist bl.example: https://bl.example/127.0.0.1")
	c.do("RCPT TO:<grace@example.com>", "550 5.7.1")
	c.do("DATA", "554 5.5.1")
	// Once for the message, and once more for the next one.
	c.do("RSET", "250")
	c.do("MAIL FROM:<>", "250")
	c.do("RCPT TO:<ada@example.com>", "550 5.7.1")
	if got := noted("bl.example"); got != "example.com refused blocklist bl.example 127.0.0.1 example.org 1; example.com refused blocklist bl.example 127.0.0.1  1" {
		t.Errorf("noted %q", got)
	}
}

// noted gives what package blocked has, of the reasons with text in them.
func noted(text string) string {
	var got []string
	for _, b := range blocked.Take() {
		if strings.Contains(b.Reason, text) {
			got = append(got, fmt.Sprintf("%s %s %s %s %d", b.ToDomain, b.Reason, b.IP, b.FromDomain, b.Count))
		}
	}
	slices.Sort(got)
	slices.Reverse(got)
	return strings.Join(got, "; ")
}

func TestJunkBlocklist(t *testing.T) {
	f, q := forwarding(t, listed(blocklist.Listing{List: "junk.example"}))
	c := f.connect()
	c.send(hello, "250", "grace@example.com")
	if in, junk := f.messages(f.grace, store.RoleInbox), f.messages(f.grace, store.RoleJunk); len(in) != 0 || len(junk) != 1 {
		t.Errorf("%d in the inbox, %d in junk", len(in), len(junk))
	}
	// Spam does not go on to another server. Who keeps a copy has that, and otherwise the sender
	// hears of it.
	c.send(hello, "550 5.7.1 The message looks like spam", "sales@example.com")
	c.send(hello, "550 5.7.1 The message looks like spam", "sales@example.com", "grace@example.com")
	a, err := address.Parse("ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.KeepForwarded(t.Context(), a, true); err != nil {
		t.Fatal(err)
	}
	c.send(hello, "250", "ada@example.com", "grace@example.com")
	if a, g := f.messages(f.ada, store.RoleJunk), f.messages(f.grace, store.RoleJunk); len(a) != 1 || len(g) != 2 {
		t.Errorf("ada has %d and grace %d in junk", len(a), len(g))
	}
	if len(q) != 0 {
		t.Errorf("%d are forwarded", len(q))
	}
}

func TestDomainBlocklist(t *testing.T) {
	var asked []string
	lists := blocklist.New(testdns.Records{
		"bad.example.dbl.example": {"127.0.1.2"}, "example.com.dbl.example": {"127.0.1.2"},
	}, blocklist.Lists{Domains: []string{"dbl.example"}}, slog.New(slog.DiscardHandler))
	var log strings.Builder
	f := newFixture(t, func(o *Options) {
		o.DomainsListed = func(ctx context.Context, names []string) []blocklist.Listing {
			asked = names
			return lists.LookDomains(ctx, names)
		}
		o.Log = slog.New(slog.NewTextHandler(&log, nil))
	})
	c := f.connect()
	for _, test := range []struct {
		content string
		junk    bool
		asked   string
	}{
		{hello, false, "example.org example.org"},
		// This domain is here.
		{"From: ada@example.org\r\n\r\nhttps://www.example.com/\r\n", false, "example.org example.org www.example.com"},
		{"From: ada@example.org\r\n\r\nhttps://www.bad.example/\r\n", true, "example.org example.org www.bad.example"},
		{"From: Ada <ada@mail.bad.example>\r\n\r\nHello\r\n", true, "example.org mail.bad.example"},
		{"From: Ada <ada@example.org>\r\nReply-To: ada@BAD.example\r\n\r\nHello\r\n", true, "example.org example.org BAD.example"},
	} {
		in, junk := len(f.messages(f.ada, store.RoleInbox)), len(f.messages(f.ada, store.RoleJunk))
		c.send(test.content, "250", "ada@example.com")
		if test.junk {
			junk++
		} else {
			in++
		}
		if i, j := len(f.messages(f.ada, store.RoleInbox)), len(f.messages(f.ada, store.RoleJunk)); i != in || j != junk {
			t.Errorf("%q: %d in the inbox and %d in junk, want %d and %d", test.content, i, j, in, junk)
		}
		if got := strings.Join(asked, " "); got != test.asked {
			t.Errorf("%q: asked %s", test.content, got)
		}
	}
	f.stop()
	<-f.stopped
	if want := `junk="[blocklist dbl.example has bad.example]"`; !strings.Contains(log.String(), want) {
		t.Errorf("the log does not say %s", want)
	}
	if got := noted("dbl.example"); got != "example.com junk blocklist dbl.example 127.0.0.1 example.org 3" {
		t.Errorf("noted %q", got)
	}
}

// Mail from somebody that the account wrote to is not for Junk, when it is certain that it is theirs.
func TestKnownSender(t *testing.T) {
	f := newFixture(t, nil)
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	c := f.connect()
	c.send(hello, "250", "ada@example.com")
	// The filter takes a second one like it for spam.
	stored := f.messages(f.ada, store.RoleInbox)[0]
	parsed, err := message.Parse(strings.NewReader(stored))
	if err != nil {
		t.Fatal(err)
	}
	words, err := bayes.Words(parsed, strings.NewReader(stored))
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range append(words, 0) {
		ham := 0
		if word == 0 {
			ham = 100
		}
		if _, err := f.db.Exec("INSERT INTO spam_words (account_id, word, spam, ham, learned_on) VALUES (?, ?, 100, ?, CURRENT_DATE)", f.ada, word, ham); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.db.Exec("UPDATE accounts SET filters_spam = 1 WHERE id = ?", f.ada); err != nil {
		t.Fatal(err)
	}
	check := func(what string, inbox, junk int) {
		t.Helper()
		c.send(hello, "250", "ada@example.com")
		if i, j := len(f.messages(f.ada, store.RoleInbox)), len(f.messages(f.ada, store.RoleJunk)); i != inbox || j != junk {
			t.Errorf("%s: %d in the inbox and %d in junk", what, i, j)
		}
	}
	check("a stranger", 1, 1)
	spooler, err := blob.NewSpooler(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spool := spooler.New(100)
	defer spool.Close()
	io.WriteString(spool, "hello")
	to, err := address.ParseRemote("ada@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.AddOutgoing(t.Context(), store.NewOutgoing{Account: f.ada, Sender: "ada@example.com", Content: spool, Recipients: []store.NewRecipient{{Address: to}}}); err != nil {
		t.Fatal(err)
	}
	check("somebody known", 2, 1)
	f.dns["example.org"] = []string{"v=spf1 ?all"}
	check("somebody who says so", 2, 2)
}

func TestOtherFilter(t *testing.T) {
	var reply string
	var asked *http.Request
	var content string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		asked, content = r, string(b)
		if reply == "" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		io.WriteString(w, reply)
	}))
	defer server.Close()
	var log strings.Builder
	f := newFixture(t, func(o *Options) {
		var err error
		if o.Filter, err = filter.New(server.URL, ""); err != nil {
			t.Fatal(err)
		}
		o.DNS = testdns.Records{}
		o.Log = slog.New(slog.NewTextHandler(&log, nil))
	})
	c := f.connect()
	for _, test := range []struct{ reply, want string }{
		{`{"action": "no action", "score": 1}`, "250"},
		{`{"action": "add header", "score": 9, "symbols": {"BAYES": {"score": 9}}}`, "250"},
		{`{"action": "soft reject", "messages": {"smtp_message": "Come back later"}}`, "451 4.7.1 Come back later"},
		{`{"action": "soft reject"}`, "451 4.7.1 The message is not accepted now"},
		{`{"action": "reject"}`, "550 5.7.1 The message is refused as spam"},
		{"", "250"},
	} {
		reply = test.reply
		c.send(hello, test.want, "ada@example.com")
	}
	if in, junk := f.messages(f.ada, store.RoleInbox), f.messages(f.ada, store.RoleJunk); len(in) != 2 || len(junk) != 1 {
		t.Errorf("%d in the inbox, %d in junk", len(in), len(junk))
	}
	expectCounted(t, map[string]int64{
		"in.scanned/example.com": 5, "in.filter_failed": 1, "in.messages": 3, "in.spam.filter/example.com": 1, "in.ham": 2,
		"in.deferred.spam": 2, "in.refused.spam/example.com": 1,
	})
	if h := asked.Header; content != hello || h.Get("Ip") != "127.0.0.1" || h.Get("Hostname") != "unknown" || h.Get("Helo") != "mail.example.org" ||
		h.Get("From") != "ada@example.org" || !slices.Equal(h.Values("Rcpt"), []string{"ada@example.com"}) || !strings.HasPrefix(h.Get("Authentication-Results"), "mx.example.com; spf=none") {
		t.Errorf("it was asked %v %q", h, content)
	}
	f.stop()
	<-f.stopped
	for _, want := range []string{`filter="score 9.0: BAYES"`, "junk=[filter]", "gives no answer"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %s", want)
		}
	}
}

// withNames is a DNS that also has the names of addresses.
type withNames struct {
	testdns.Records
	names map[string][]string
}

func (w withNames) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return w.names[addr], nil
}

func TestNameOf(t *testing.T) {
	dns := withNames{
		testdns.Records{"mail.example.org": {"192.0.2.1"}, "bank.example": {"192.0.2.9"}, "two.example": {"2001:db8::1", "192.0.2.2"}},
		map[string][]string{"192.0.2.1": {"mail.example.org."}, "192.0.2.2": {"bank.example.", "two.example."}, "192.0.2.4": {"bank.example."}},
	}
	for ip, want := range map[string]string{"192.0.2.1": "mail.example.org", "192.0.2.2": "two.example", "192.0.2.3": "unknown", "192.0.2.4": "unknown"} {
		if got := nameOf(t.Context(), dns, netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s is %s, want %s", ip, got, want)
		}
	}
}

func TestSpamPolicy(t *testing.T) {
	f := newFixture(t, listed(blocklist.Listing{List: "junk.example"}))
	f.dns["example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	set := func(account uint64, p store.SpamPolicy) {
		t.Helper()
		if err := f.store.SetAccountSpamPolicy(t.Context(), account, p); err != nil {
			t.Fatal(err)
		}
	}
	count := func(what string, account uint64, inbox, junk int) {
		t.Helper()
		if i, j := len(f.messages(account, store.RoleInbox)), len(f.messages(account, store.RoleJunk)); i != inbox || j != junk {
			t.Errorf("%s: %d in the inbox and %d in junk, want %d and %d", what, i, j, inbox, junk)
		}
	}
	c := f.connect()
	// Grace takes everything from example.org, also what a blocklist names.
	set(f.grace, store.SpamPolicy{Allow: []string{"example.org"}})
	c.send(hello, "250", "ada@example.com", "grace@example.com")
	count("ada", f.ada, 0, 1)
	count("grace", f.grace, 1, 0)
	// Ada refuses spam, which she cannot when Grace takes it.
	set(f.ada, store.SpamPolicy{Action: store.SpamRefuse})
	c.send(hello, "550 5.7.1 The message is refused as spam", "ada@example.com")
	c.send(hello, "250", "ada@example.com", "grace@example.com")
	count("ada", f.ada, 0, 2)
	count("grace", f.grace, 2, 0)
	// Only when it is sure that the author wrote it.
	f.dns["example.org"] = []string{"v=spf1 ?all"}
	c.send(hello, "250", "grace@example.com")
	count("grace", f.grace, 2, 1)

	// The envelope sender is blocked when the recipient is named, an address before a domain.
	set(f.grace, store.SpamPolicy{Allow: []string{"example.org"}, Block: []string{"ada@example.org"}})
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<grace@example.com>", "550 5.7.1 The recipient does not take mail from this sender")
	c.do("RCPT TO:<ada@example.com>", "250")
	c.do("RSET", "250")
	if err := f.store.SetDomainSpamPolicy(t.Context(), "example.com", store.SpamPolicy{Block: []string{"spam.example"}}); err != nil {
		t.Fatal(err)
	}
	c.do("MAIL FROM:<win@mail.spam.example>", "250")
	c.do("RCPT TO:<ada@example.com>", "550 5.7.1 The recipient does not take mail from this sender")
	c.do("RSET", "250")
	expectCounted(t, map[string]int64{"in.recipient_refused.blocked/example.com": 2})
}

// An account that does not receive now is refused; what it forwards still goes on.
func TestNotReceiving(t *testing.T) {
	f, q := forwarding(t)
	a, err := address.Parse("ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.KeepForwarded(t.Context(), a, true); err != nil {
		t.Fatal(err)
	}
	yes := true
	for _, account := range []uint64{f.ada, f.grace} {
		if err := f.store.UpdateAccount(t.Context(), account, store.AccountUpdate{NoReceiving: &yes}); err != nil {
			t.Fatal(err)
		}
	}
	c := f.connect()
	c.do("MAIL FROM:<ada@example.org>", "250")
	c.do("RCPT TO:<grace@example.com>", "550 5.2.1 This mailbox does not take mail now")
	c.do("RCPT TO:<ada@example.com>", "250")
	c.do("RSET", "250")
	c.send(hello, "250", "ada@example.com")
	if len(f.messages(f.ada, store.RoleInbox)) != 0 || len(q) != 1 {
		t.Errorf("ada has %d, %d forwarded", len(f.messages(f.ada, store.RoleInbox)), len(q))
	}
	expectCounted(t, map[string]int64{"in.recipient_refused.closed/example.com": 1})
}

// Mail from a domain that was registered a few days ago goes to Junk, and from one of a few
// weeks the own filter needs less for it.
func TestYoungDomain(t *testing.T) {
	day := 24 * time.Hour
	registered := map[string]time.Time{}
	var asked []string
	var mu sync.Mutex
	var log strings.Builder
	f := newFixture(t, func(o *Options) {
		// Both domains are asked at the same time.
		o.Registered = func(ctx context.Context, domain string) time.Time {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, domain)
			return registered[domain]
		}
		o.NewDomain, o.YoungDomain = 7*day, 30*day
		o.Log = slog.New(slog.NewTextHandler(&log, nil))
	})
	c := f.connect()
	tests := []struct {
		age     time.Duration
		author  string
		junk    bool
		asked   string
		logged  string
		message string
	}{
		{3 * day, "ada@example.org", true, "example.org", `junk="[new domain example.org (3 days)]"`, "a new domain"},
		{20 * day, "ada@example.org", false, "example.org", `young_domain="example.org (20 days)"`, "a young domain"},
		{400 * day, "ada@example.org", false, "example.org", "", "an old domain"},
		{0, "ada@example.org", false, "example.org", "", "a domain without a date"},
		// The author counts as well, with the part that was registered; a domain here does not.
		{400 * day, "ada@mail.new.example", true, "example.org new.example", `junk="[new domain new.example (1 days)]"`, "a new author"},
		{3 * day, "ada@example.com", true, "example.org", "", "a new sender with an author here"},
	}
	for _, test := range tests {
		mu.Lock()
		clear(registered)
		if test.age > 0 {
			registered["example.org"] = time.Now().Add(-test.age)
		}
		registered["new.example"] = time.Now().Add(-day - time.Hour)
		asked = nil
		mu.Unlock()
		in, junk := len(f.messages(f.ada, store.RoleInbox)), len(f.messages(f.ada, store.RoleJunk))
		c.send("From: Ada <"+test.author+">\r\nSubject: hello\r\n\r\nhello\r\n", "250", "ada@example.com")
		if test.junk {
			junk++
		} else {
			in++
		}
		if i, j := len(f.messages(f.ada, store.RoleInbox)), len(f.messages(f.ada, store.RoleJunk)); i != in || j != junk {
			t.Errorf("%s: %d in the inbox and %d in junk, want %d and %d", test.message, i, j, in, junk)
		}
		mu.Lock()
		slices.Sort(asked)
		if got := strings.Join(asked, " "); got != test.asked {
			t.Errorf("%s: asked %s", test.message, got)
		}
		mu.Unlock()
	}
	f.stop()
	<-f.stopped
	for _, test := range tests {
		if test.logged != "" && !strings.Contains(log.String(), test.logged) {
			t.Errorf("%s: the log does not say %s", test.message, test.logged)
		}
	}
}
