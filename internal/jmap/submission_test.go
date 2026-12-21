// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// noQueue forgets what it is told: these tests do the deliveries themselves.
type noQueue struct{}

func (noQueue) Add(context.Context, []store.Due) error { return nil }

// newSender is a fixture that can send. The identity of ada is i1.
func newSender(t *testing.T) *fixture {
	f := newFixture(t)
	f.handler.Outbox = outbox.New(outbox.Options{
		Hostname: "mail.example.com", Store: f.store, Queue: noQueue{}, Spooler: f.spooler, Log: slog.New(slog.NewTextHandler(t.Output(), nil)), RecipientsPerHour: 50,
	})
	t.Cleanup(f.handler.Outbox.Close)
	through, err := queueworker.NewThrough(filepath.Join(t.TempDir(), "queue"), f.store, f.handler.Outbox, f.handler.Log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })
	return f
}

func TestWithoutSubmission(t *testing.T) {
	f := newFixture(t)
	if _, body := f.request("GET", "/.well-known/jmap", ""); strings.Contains(body, "submission") {
		t.Errorf("a server that does not send says: %s", body)
	}
	if res, body := f.request("POST", "/jmap/api", `{"using": ["urn:ietf:params:jmap:submission"], "methodCalls": []}`); res.StatusCode != 400 || !strings.Contains(body, "unknownCapability") {
		t.Errorf("%s: %s", res.Status, body)
	}
	f.one("Identity/get", `{"accountId": "a1", "ids": null}`, `error {"type": "unknownMethod"}`)
}

func TestIdentities(t *testing.T) {
	f := newSender(t)
	_, body := f.request("GET", "/.well-known/jmap", "")
	if path, ok := differs(body, `{"capabilities": {"urn:ietf:params:jmap:submission": {}}, "primaryAccounts": {"urn:ietf:params:jmap:submission": "a1"},
		"accounts": {"a1": {"accountCapabilities": {"urn:ietf:params:jmap:submission": {"maxDelayedSend": 2592000, "submissionExtensions": {"FUTURERELEASE": []}}}}}}`); ok {
		t.Errorf("session: %s differs: %s", path, body)
	}

	f.one("Identity/get", `{"accountId": "a1", "ids": null}`, `Identity/get {"state": "1", "notFound": [], "list": [
		{"id": "i1", "name": "", "email": "ada@example.com", "replyTo": null, "bcc": null, "textSignature": "", "htmlSignature": "", "mayDelete": true}]}`)
	f.one("Identity/set", `{"accountId": "a1", "create": {
		"a": {"name": "Ada", "email": "ada+work@example.com", "replyTo": [{"name": null, "email": "office@example.com"}], "textSignature": "Regards"},
		"b": {"email": "grace@example.com"}, "c": {"email": "nobody@example.org"}, "d": {"name": "x"}, "e": {"email": "ada@example.com", "mayDelete": false},
		"f": {"email": "ada@example.com", "bcc": [{"email": "a\r\nb"}]}, "g": {"email": "ada@example.com", "name": 5}}}`,
		`Identity/set {"oldState": "1", "newState": "2", "created": {"a": {"id": "i3", "mayDelete": true, "bcc": null, "htmlSignature": ""}}, "notCreated": {
			"b": {"type": "forbiddenFrom"}, "c": {"type": "forbiddenFrom"}, "d": {"type": "invalidProperties", "properties": ["email"]},
			"e": {"type": "invalidProperties", "properties": ["mayDelete"]}, "f": {"type": "invalidProperties", "properties": ["bcc"]},
			"g": {"type": "invalidProperties", "properties": ["name"]}}}`)
	f.one("Identity/set", `{"accountId": "a1", "update": {"i3": {"name": "Ada L.", "replyTo": null}, "i1": {"email": "ada+x@example.com"}, "i2": {"name": "of grace"}}}`,
		`Identity/set {"updated": {"i3": null}, "notUpdated": {"i1": {"type": "invalidProperties"}, "i2": {"type": "notFound"}}}`)
	f.one("Identity/get", `{"accountId": "a1", "ids": ["i3", "i2"], "properties": ["name", "replyTo", "textSignature"]}`,
		`Identity/get {"list": [{"id": "i3", "name": "Ada L.", "replyTo": null, "textSignature": "Regards"}], "notFound": ["i2"]}`)
	f.one("Identity/set", `{"accountId": "a1", "destroy": ["i1", "i2"]}`, `Identity/set {"destroyed": ["i1"], "notDestroyed": {"i2": {"type": "notFound"}}}`)
	f.one("Identity/changes", `{"accountId": "a1", "sinceState": "1"}`, `Identity/changes {"created": ["i3"], "updated": [], "destroyed": ["i1"], "hasMoreChanges": false}`)
}

// draft makes a message in drafts and gives its ID.
func (f *fixture) draft(raw string) string {
	f.t.Helper()
	blob := f.upload(strings.ReplaceAll(raw, "\n", "\r\n"), "message/rfc822")
	got := f.one("Email/import", `{"accountId": "a1", "emails": {"x": {"blobId": "`+blob+`", "mailboxIds": {"$drafts": true}, "keywords": {"$draft": true}}}}`, `Email/import {}`)
	id, ok := path(got, "created", "x", "id").(string)
	if !ok {
		f.t.Fatalf("no draft: %v", got)
	}
	return id
}

func TestSend(t *testing.T) {
	f := newSender(t)
	got := f.call("Email/set", `{"accountId": "a1", "create": {"draft": {"mailboxIds": {"$drafts": true}, "keywords": {"$draft": true, "$seen": true},
			"from": [{"name": "Ada", "email": "ada@example.com"}], "to": [{"email": "bob@example.org"}, {"email": "BOB@example.org"}], "cc": [{"email": "grace@example.com"}],
			"bcc": [{"email": "secret@example.net"}], "subject": "Hello", "textBody": [{"partId": "1", "type": "text/plain"}], "bodyValues": {"1": {"value": "Hi Bob"}}}}}`,
		"EmailSubmission/set", `{"accountId": "a1", "create": {"sent": {"identityId": "i1", "emailId": "#draft"}},
			"onSuccessUpdateEmail": {"#sent": {"mailboxIds/$drafts": null, "mailboxIds/$sent": true, "keywords/$draft": null}}}`)
	if len(got) != 6 || got[2] != "EmailSubmission/set" || got[4] != "Email/set" {
		t.Fatalf("answers: %s", strings.Join(got, "\n"))
	}
	if path, ok := differs(got[3], `{"created": {"sent": {"undoStatus": "final", "deliveryStatus": null, "envelope": {"mailFrom": {"email": "ada@example.com", "parameters": null},
		"rcptTo": [{"email": "bob@example.org", "parameters": null}, {"email": "grace@example.com", "parameters": null}, {"email": "secret@example.net", "parameters": null}]}}}}`); ok {
		t.Errorf("%s differs: %s", path, got[3])
	}
	f.one("Email/get", `{"accountId": "a1", "ids": ["m1"], "properties": ["mailboxIds", "keywords"]}`,
		`Email/get {"list": [{"id": "m1", "mailboxIds": {"$sent": true}, "keywords": {"$seen": true}}]}`)

	deliveries, err := f.store.Deliveries(f.ctx, []uint64{1, 2, 3})
	if err != nil || len(deliveries) != 3 {
		t.Fatalf("%d deliveries: %v", len(deliveries), err)
	}
	content, err := f.store.OpenKnownBlob(f.ctx, deliveries[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	if sent, _ := io.ReadAll(content); strings.Contains(string(sent), "secret@example.net") || !strings.Contains(string(sent), "Hi Bob") {
		t.Errorf("what is sent: %s", sent)
	}

	status := func(want string) {
		t.Helper()
		f.one("EmailSubmission/get", `{"accountId": "a1", "ids": null}`, `EmailSubmission/get {"notFound": [], "list": [
			{"id": "s1", "identityId": "i1", "emailId": "m1", "threadId": "t2", "undoStatus": "final", "dsnBlobIds": [], "mdnBlobIds": [], "deliveryStatus": `+want+`}]}`)
	}
	status(`{"bob@example.org": {"delivered": "queued", "displayed": "unknown", "smtpReply": "250 2.0.0 In the queue"}, "grace@example.com": {"delivered": "queued"}}`)
	before := f.one("EmailSubmission/get", `{"accountId": "a1", "ids": []}`, `EmailSubmission/get {}`)["state"]
	var attempts []store.Attempt
	for i, r := range []store.RecipientResult{{State: store.Delivered, Reply: "250 ok"}, {State: store.Delivered, Reply: "250 in the mailbox"}, {State: store.Failed, Reply: "550 5.1.1 unknown"}} {
		r.Recipient = deliveries[i].Recipients[0].ID
		attempts = append(attempts, store.Attempt{Delivery: deliveries[i].ID, Outgoing: deliveries[i].Outgoing, Results: []store.RecipientResult{r}})
	}
	if _, err := f.store.FinishAttempts(f.ctx, attempts); err != nil {
		t.Fatal(err)
	}
	status(`{"bob@example.org": {"delivered": "unknown", "smtpReply": "250 ok"}, "grace@example.com": {"delivered": "yes"},
		"secret@example.net": {"delivered": "no", "smtpReply": "550 5.1.1 unknown"}}`)
	f.one("EmailSubmission/changes", fmt.Sprintf(`{"accountId": "a1", "sinceState": %q}`, before),
		`EmailSubmission/changes {"created": [], "updated": ["s1"], "destroyed": []}`)

	// Only the note that it was sent goes, and the message with it when that is asked for.
	got = f.call("EmailSubmission/set", `{"accountId": "a1", "destroy": ["s1", "s9"], "onSuccessDestroyEmail": ["s1", "s9"]}`)
	if len(got) != 4 || !strings.Contains(got[1], `"destroyed":["s1"]`) || !strings.Contains(got[3], `"destroyed":["m1"]`) {
		t.Errorf("destroy: %s", strings.Join(got, "\n"))
	}
	f.one("EmailSubmission/changes", fmt.Sprintf(`{"accountId": "a1", "sinceState": %q}`, before),
		`EmailSubmission/changes {"created": [], "updated": [], "destroyed": ["s1"]}`)
}

func TestSendErrors(t *testing.T) {
	f := newSender(t)
	plain := f.draft("From: ada@example.com\nTo: bob@example.org\nSubject: x\n\nx\n")
	nobody := f.draft("From: ada@example.com\nSubject: x\n\nx\n")
	forged := f.draft("From: grace@example.com\nTo: bob@example.org\n\nx\n")
	anonymous := f.draft("To: bob@example.org\nSubject: x\n\nx\n")
	many := func(n int) string { return strings.TrimSuffix(strings.Repeat(`{"email": "bob@example.org"},`, n), ",") }
	for _, test := range []struct{ properties, want string }{
		{`"emailId": "` + plain + `"`, `{"type": "invalidProperties", "properties": ["identityId"]}`},
		{`"identityId": "i2", "emailId": "` + plain + `"`, `{"type": "invalidProperties", "properties": ["identityId"]}`},
		{`"identityId": "i1", "emailId": "m99"`, `{"type": "invalidProperties", "properties": ["emailId"]}`},
		{`"identityId": "i1", "emailId": "#nothing"`, `{"type": "invalidProperties", "properties": ["emailId"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "undoStatus": "final"`, `{"type": "invalidProperties", "properties": ["undoStatus"]}`},
		{`"identityId": "i1", "emailId": "` + nobody + `"`, `{"type": "noRecipients"}`},
		{`"identityId": "i1", "emailId": "` + forged + `"`, `{"type": "forbiddenFrom"}`},
		{`"identityId": "i1", "emailId": "` + anonymous + `"`, `{"type": "invalidEmail", "properties": ["from"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "grace@example.com"}, "rcptTo": [{"email": "bob@example.org"}]}`, `{"type": "forbiddenMailFrom"}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com"}, "rcptTo": []}`, `{"type": "noRecipients"}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com"}, "rcptTo": [{"email": "bob"}, {"email": "bob@example.org"}, {"email": "x@example.com"}]}`,
			`{"type": "invalidRecipients", "invalidRecipients": ["bob", "x@example.com"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com"}, "rcptTo": [` + many(1001) + `]}`, `{"type": "tooManyRecipients", "maxRecipients": 1000}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com"}, "rcptTo": [` + many(51) + `]}`,
			`{"type": "forbiddenToSend"}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com", "parameters": {"HOLDFOR": "9999999"}}, "rcptTo": [{"email": "bob@example.org"}]}`,
			`{"type": "invalidProperties", "properties": ["envelope"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com"}, "rcptTo": [{"email": "bob@example.org", "parameters": {"NOTIFY": "SOMETIMES"}}]}`,
			`{"type": "invalidProperties", "properties": ["envelope"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"rcptTo": [{"email": "bob@example.org"}]}`, `{"type": "invalidProperties", "properties": ["envelope"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"mailFrom": {"email": "ada@example.com", "parameters": {"HOLDFOR": "5", "HOLDUNTIL": "2027-01-01T00:00:00Z"}},
			"rcptTo": [{"email": "bob@example.org"}]}`, `{"type": "invalidProperties", "properties": ["envelope"]}`},
		{`"identityId": "i1", "emailId": "` + plain + `", "envelope": {"rcpt": 1}`, `{"type": "invalidProperties", "properties": ["envelope"]}`},
	} {
		got := f.call("EmailSubmission/set", `{"accountId": "a1", "create": {"x": {`+test.properties+`}}, "onSuccessDestroyEmail": ["#x"]}`)
		if len(got) != 2 {
			t.Errorf("%s: %d answers", test.properties, len(got)/2)
		}
		if path, ok := differs(got[1], `{"created": null, "notCreated": {"x": `+test.want+`}}`); ok {
			t.Errorf("%.300s: %s differs\n got %s\nwant %s", test.properties, path, got[1], test.want)
		}
	}
	if ids, err := f.store.FindSubmissions(f.ctx, 1, nil, nil); err != nil || len(ids) > 0 {
		t.Errorf("%v %v were sent", ids, err)
	}
}

func TestSendLater(t *testing.T) {
	f := newSender(t)
	id := f.draft("From: ada@example.com\nTo: bob@example.org\nSubject: x\n\nx\n")
	send := func(parameters string) {
		t.Helper()
		f.one("EmailSubmission/set", `{"accountId": "a1", "create": {"x": {"identityId": "i1", "emailId": "`+id+`", "envelope": {
			"mailFrom": {"email": "ada@example.com", "parameters": `+parameters+`}, "rcptTo": [{"email": "bob@example.org", "parameters": {"NOTIFY": "SUCCESS,FAILURE", "ORCPT": "rfc822;b@example.org"}}]}}}}`,
			`EmailSubmission/set {"notCreated": null}`)
	}
	send(`{"HOLDFOR": "3600", "RET": "HDRS", "ENVID": "abc"}`)
	send(`{"holduntil": "` + time.Now().Add(24*time.Hour).UTC().Format(utcDate) + `"}`)
	send(`null`)
	f.one("EmailSubmission/get", `{"accountId": "a1", "ids": ["s1", "s3"], "properties": ["undoStatus", "deliveryStatus", "envelope"]}`, `EmailSubmission/get {"list": [
		{"id": "s1", "undoStatus": "pending", "deliveryStatus": null, "envelope": {"mailFrom": {"parameters": {"HOLDFOR": "3600", "RET": "HDRS", "ENVID": "abc"}}}}, {"id": "s3", "undoStatus": "final"}]}`)
	deliveries, err := f.store.Deliveries(f.ctx, []uint64{1})
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("%d deliveries: %v", len(deliveries), err)
	}
	if d := deliveries[0]; d.EnvelopeID != "abc" || d.Flags&store.HeaderOnly == 0 || d.Recipients[0].Notify != store.NotifySuccess|store.NotifyFailure || d.Recipients[0].Original != "rfc822;b@example.org" {
		t.Errorf("the delivery is %+v", d)
	}

	query := func(args, want string) {
		t.Helper()
		f.one("EmailSubmission/query", `{"accountId": "a1", `+args+`}`, `EmailSubmission/query {"canCalculateChanges": false, "ids": `+want+`}`)
	}
	query(`"sort": [{"property": "sentAt", "isAscending": false}]`, `["s2", "s1", "s3"]`)
	query(`"filter": {"undoStatus": "pending"}, "sort": [{"property": "sentAt"}], "position": 1`, `["s2"]`)
	query(`"filter": {"emailIds": ["`+id+`"], "identityIds": ["i1"], "after": "`+time.Now().Add(2*time.Hour).UTC().Format(utcDate)+`"}`, `["s2"]`)
	query(`"filter": {"operator": "AND", "conditions": [{"undoStatus": "final"}, {"threadIds": ["t2"]}]}`, `["s3"]`)
	query(`"filter": {"identityIds": ["i2"]}`, `[]`)
	query(`"filter": {"emailIds": []}`, `[]`)
	f.one("EmailSubmission/query", `{"accountId": "a1", "filter": {"color": "red"}}`, `error {"type": "unsupportedFilter"}`)
	f.one("EmailSubmission/query", `{"accountId": "a1", "sort": [{"property": "size"}]}`, `error {"type": "unsupportedSort"}`)
	f.one("EmailSubmission/queryChanges", `{"accountId": "a1", "sinceQueryState": "1"}`, `error {"type": "cannotCalculateChanges"}`)

	f.one("EmailSubmission/set", `{"accountId": "a1", "update": {"s1": {"undoStatus": "canceled"}, "s2": {"undoStatus": "final"}, "s3": {"undoStatus": "canceled"}, "s4": {"undoStatus": "canceled"}}}`,
		`EmailSubmission/set {"updated": {"s1": null}, "notUpdated": {"s2": {"type": "invalidProperties"}, "s3": {"type": "cannotUnsend"}, "s4": {"type": "notFound"}}}`)
	f.one("EmailSubmission/get", `{"accountId": "a1", "ids": ["s1"]}`, `EmailSubmission/get {"list": [{"undoStatus": "canceled", "deliveryStatus": null}]}`)
	if deliveries, err := f.store.Deliveries(f.ctx, []uint64{1}); err != nil || len(deliveries) > 0 {
		t.Errorf("after taking it back there is %v %v", deliveries, err)
	}
	query(`"filter": {"undoStatus": "canceled"}`, `["s1"]`)
}

// A message that is sent waits in the queue folder for a moment, and is pending then.
func TestWaitingSubmission(t *testing.T) {
	f := newSender(t)
	folder, err := queuedir.Open(filepath.Join(t.TempDir(), "queue"))
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { folder.Close() })
	f.handler.Folder = folder
	bob := address.Address{Local: "bob", Domain: "example.org"}
	for id, account := range map[uint64]uint64{42: 1, 43: 2} {
		out := &store.NewOutgoing{
			ID: id, Account: account, SendAt: time.Now().Add(time.Hour), Recipients: []store.NewRecipient{{Address: bob}},
			Submission: &store.NewSubmission{Identity: 1, Message: 1, Thread: 2, Envelope: `{"mailFrom": {"email": "ada@example.com", "parameters": null}}`},
		}
		if _, err := folder.Put(queuedir.Envelope{Kind: queuedir.Out, Out: out}, nil); err != nil {
			t.Fatal(err)
		}
	}
	f.one("EmailSubmission/get", `{"accountId": "a1", "ids": ["s42", "s43"]}`, `EmailSubmission/get {"notFound": ["s43"], "list": [
		{"id": "s42", "identityId": "i1", "emailId": "m1", "threadId": "t2", "undoStatus": "pending", "deliveryStatus": null,
		"envelope": {"mailFrom": {"email": "ada@example.com", "parameters": null}}}]}`)
}

// An account that cannot send now can still read its mail.
func TestNoSending(t *testing.T) {
	f := newSender(t)
	yes := true
	if err := f.store.UpdateAccount(f.ctx, 1, store.AccountUpdate{NoSending: &yes}); err != nil {
		t.Fatal(err)
	}
	f.one("Mailbox/get", `{"accountId": "a1", "ids": ["$inbox"], "properties": ["name"]}`, `Mailbox/get {"list": [{"name": "Inbox"}]}`)
	id := f.draft("From: ada@example.com\nTo: bob@example.org\nSubject: Hi\n\nHello\n")
	f.one("EmailSubmission/set", `{"accountId": "a1", "create": {"sent": {"identityId": "i1", "emailId": "`+id+`"}}}`,
		`error {"type": "forbidden"}`)
}

// An account that cannot get at its mail now is not let in.
func TestNoReading(t *testing.T) {
	f := newFixture(t)
	yes := true
	if err := f.store.UpdateAccount(f.ctx, 1, store.AccountUpdate{NoReading: &yes}); err != nil {
		t.Fatal(err)
	}
	if res, body := f.request("GET", "/.well-known/jmap", ""); res.StatusCode != 403 || !strings.Contains(body, "cannot get at its mail") {
		t.Errorf("%s: %s", res.Status, body)
	}
}
