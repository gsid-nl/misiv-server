// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// early keeps the deliveries that have to be tried now.
type early []uint64

func (e *early) AddEarly(_ context.Context, due []store.Due) error {
	for _, d := range due {
		*e = append(*e, d.Delivery)
	}
	return nil
}

// send puts a message in the queue that the first server it was for refused for now, and gives
// its deliveries.
func (f *fixture) send(account string, to ...string) []uint64 {
	f.t.Helper()
	spooler, err := blob.NewSpooler(f.t.TempDir())
	if err != nil {
		f.t.Fatal(err)
	}
	content := spooler.New(1 << 20)
	defer content.Close()
	io.WriteString(content, "Subject: hello\r\n\r\n")
	o := store.NewOutgoing{Content: content, Sender: account}
	if account != "" {
		a, _ := address.Parse(account)
		if o.Account, err = f.store.FindAccount(f.t.Context(), a); err != nil {
			f.t.Fatal(err)
		}
	}
	for _, text := range to {
		a, _ := address.ParseRemote(text)
		o.Recipients = append(o.Recipients, store.NewRecipient{Address: a})
	}
	id, due, err := f.store.AddOutgoing(f.t.Context(), o)
	if err != nil {
		f.t.Fatal(err)
	}
	var ids []uint64
	for _, d := range due {
		ids = append(ids, d.Delivery)
	}
	list, err := f.store.Deliveries(f.t.Context(), ids[:1])
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.store.FinishAttempts(f.t.Context(), []store.Attempt{{
		Delivery: ids[0], Outgoing: id, Next: time.Now().Add(time.Hour),
		Results: []store.RecipientResult{{Recipient: list[0].Recipients[0].ID, Reply: "451 4.7.1 Later", Server: "mx." + list[0].Domain}},
	}}); err != nil {
		f.t.Fatal(err)
	}
	return ids
}

func TestQueue(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"GET /v1/queue", "", `200 {"messages": [], "next": null}`},
		step{"GET /v1/queue/totals", "", `200 {"messages": 0, "accounts": [], "domains": []}`},
		step{"POST /v1/domains", `{"name": "example.com"}`, "201"},
		step{"POST /v1/accounts", `{"address": "ada@example.com", "aliases": ["info@example.com"]}`, "201"},
		step{"POST /v1/accounts", `{"address": "bob@example.com"}`, "201"},
	)
	first := f.send("ada@example.com", "eve@one.example", "fay@two.example")
	f.send("bob@example.com", "gus@two.example")
	f.send("", "hal@three.example")
	const one = `{"id": 1, "account": "ada@example.com", "sender": "ada@example.com", "forwardedFor": null, "sizeBytes": 18, "deliveries": [
		{"domain": "one.example", "attempts": 1, "recipients": [{"address": "eve@one.example", "reply": "451 4.7.1 Later", "server": "mx.one.example"}]},
		{"domain": "two.example", "attempts": 0, "recipients": [{"address": "fay@two.example", "reply": null, "server": null}]}]}`
	f.steps(
		step{"GET /v1/queue", "", `200 {"messages": [` + one + `, {"id": 2}, {"id": 3, "account": null, "sender": ""}], "next": null}`},
		step{"GET /v1/queue?limit=1&after=1", "", `200 {"messages": [{"id": 2}], "next": "2"}`},
		step{"GET /v1/queue?account=info@example.com", "", `200 {"messages": [{"id": 1}]}`},
		step{"GET /v1/queue?domain=two.example", "", `200 {"messages": [{"id": 1, "deliveries": [{"domain": "two.example"}]}, {"id": 2}]}`},
		step{"GET /v1/queue?account=eve@example.com", "", `404 {"error": "not_found"}`},
		step{"GET /v1/queue?limit=101", "", `400 {"error": "invalid"}`},
		step{"GET /v1/queue/1", "", "200 " + one},
		step{"GET /v1/queue/4", "", `404 {"error": "not_found"}`},
		step{"GET /v1/queue/one", "", `400 {"error": "invalid"}`},
		step{"GET /v1/queue/totals", "", `200 {"messages": 3, "accounts": [{"account": "ada@example.com", "messages": 1}, {"account": "bob@example.com", "messages": 1}],
			"domains": [{"domain": "two.example", "messages": 2}, {"domain": "one.example", "messages": 1}, {"domain": "three.example", "messages": 1}]}`},

		step{"POST /v1/queue/1/retry", "", `200 {"id": 1}`},
		step{"POST /v1/queue/4/retry", "", `404 {"error": "not_found"}`},
		step{"POST /v1/queue/retry", "", `400 {"error": "invalid"}`},
		step{"POST /v1/queue/retry?domain=three.example", "", `200 {"retried": 1}`},

		step{"DELETE /v1/queue", "", `400 {"error": "invalid"}`},
		step{"DELETE /v1/queue?acount=ada@example.com", "", `400 {"error": "invalid"}`},
		step{"DELETE /v1/queue?domain=two.example&limit=1", "", `400 {"error": "invalid"}`},
		step{"DELETE /v1/queue?domain=", "", `400 {"error": "invalid"}`},
		step{"DELETE /v1/queue?account=bob@example.com&account=ada@example.com", "", `400 {"error": "invalid"}`},
		step{"DELETE /v1/queue?account=ada@example.com&domain=two.example", "", `200 {"removed": 1}`},
		step{"GET /v1/queue/1", "", `200 {"deliveries": [{"domain": "one.example"}]}`},
		step{"DELETE /v1/queue/1", "", "204"},
		step{"DELETE /v1/queue/1", "", `404 {"error": "not_found"}`},
		step{"DELETE /v1/queue?account=bob@example.com", "", `200 {"removed": 1}`},
		step{"GET /v1/queue", "", `200 {"messages": [{"id": 3}]}`},
	)
	if !slices.Equal(f.queue, []uint64{first[0], 4}) {
		t.Errorf("these were tried now: %v", f.queue)
	}
}

func TestParseWaiting(t *testing.T) {
	f := newFixture(t)
	f.steps(
		step{"POST /v1/domains", `{"name": "example.com"}`, "201"},
		step{"POST /v1/accounts", `{"address": "ada@example.com"}`, "201"},
	)
	for text, want := range map[string]store.WaitingFilter{"12": {ID: 12}, "Ada@example.com": {Account: 1}, "Example.org": {Domain: "example.org"}} {
		if got, err := ParseWaiting(t.Context(), f.store, text); err != nil || got != want {
			t.Errorf("%s: %+v and %v", text, got, err)
		}
	}
	for text, want := range map[string]string{"eve@example.com": "not found", "0": "not the number", "": "not the number", "all of them": "not the number"} {
		if got, err := ParseWaiting(t.Context(), f.store, text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v and %v", text, got, err)
		}
	}
}

func TestFailed(t *testing.T) {
	f := newFixture(t)
	out := store.NewOutgoing{ID: 7, Sender: "ada@example.com", Recipients: []store.NewRecipient{{Address: address.Address{Local: "bob", Domain: "example.org"}}}}
	name, err := f.folder.Put(queuedir.Envelope{Kind: queuedir.Out, Out: &out}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.folder.Fail(name, "blob 1234: not found"); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"GET /v1/queue/failed", "", `200 {"messages": [{"name": "out-7", "kind": "out", "reason": "blob 1234: not found",
			"sender": "ada@example.com", "recipients": ["bob@example.org"]}]}`},
		step{"GET /v1/queue/failed/out-7", "", `200 {"name": "out-7", "kind": "out"}`},
		step{"GET /v1/queue/failed/out-8", "", `404 {"error": "not_found"}`},
		step{"GET /v1/queue/failed/in-1%2F..%2F..%2Fx", "", `404 {"error": "not_found"}`},
		step{"POST /v1/queue/failed/out-7/retry", "", "204"},
		step{"GET /v1/queue/failed", "", `200 {"messages": []}`},
	)
	if _, _, err := f.folder.Read(name); err != nil {
		t.Errorf("not back in the queue folder: %v", err)
	}
	if err := f.folder.Fail(name, "again"); err != nil {
		t.Fatal(err)
	}
	f.steps(
		step{"DELETE /v1/queue/failed/out-7", "", "204"},
		step{"DELETE /v1/queue/failed/out-7", "", `404 {"error": "not_found"}`},
	)
}
