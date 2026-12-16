// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testpush"
	"github.com/gsid-nl/misiv-server/internal/webpush"
)

// TestPushMethods has all that does not need a push service.
func TestPushMethods(t *testing.T) {
	f := newFixture(t)
	_, session := f.request("GET", "/.well-known/jmap", "")
	if path, different := differs(session, `{"capabilities": {"urn:ietf:params:jmap:webpush-vapid": {"applicationServerKey": "the public key"}}}`); different {
		t.Errorf("%s differs: %s", path, session)
	}
	in := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(utcDate) }
	p256dh, auth := testpush.New(t).Keys()
	keys := `{"p256dh": "` + p256dh + `", "auth": "` + auth + `"}`

	day := in(24 * time.Hour)
	got := f.one("PushSubscription/set", `{"create": {"a": {"deviceClientId": "one", "url": "https://push.example.com/a", "expires": "`+day+`", "types": ["Email", "Other"]},
		"b": {"deviceClientId": "two", "url": "https://push.example.com/b", "keys": `+keys+`, "verificationCode": null, "expires": null, "types": null}}}`,
		`PushSubscription/set {"created": {"a": {"id": "d1", "expires": "`+day+`", "keys": null, "verificationCode": null}, "b": {"id": "d2"}},
		"notCreated": null, "updated": null, "notUpdated": null, "destroyed": null, "notDestroyed": null}`)
	for _, name := range []string{"accountId", "oldState", "newState"} {
		if _, has := got[name]; has {
			t.Errorf("the answer has %s", name)
		}
	}
	expires, err := time.Parse(utcDate, path(got, "created", "b", "expires").(string))
	if left := time.Until(expires); err != nil || left < pushLifetime-time.Minute || left > pushLifetime {
		t.Errorf("it is over at %v, %v", expires, err)
	}
	// What has null was not given, and what was given is not in the answer.
	if b := path(got, "created", "b").(map[string]any); len(b) != 2 {
		t.Errorf("made %v", b)
	}

	one := `{"id": "d1", "deviceClientId": "one", "verificationCode": null, "expires": "` + day + `", "types": ["Email", "Other"]}`
	got = f.one("PushSubscription/get", `{"ids": ["d1", "d9", "nonsense", "d1"]}`, `PushSubscription/get {"list": [`+one+`], "notFound": ["d9", "nonsense"]}`)
	if o := got["list"].([]any)[0].(map[string]any); len(got) != 2 || len(o) != 5 {
		t.Errorf("the answer has too much: %v", got)
	}
	f.one("PushSubscription/get", `{}`, `PushSubscription/get {"list": [`+one+`, {"id": "d2", "types": null}], "notFound": []}`)
	f.one("PushSubscription/get", `{"ids": null, "properties": ["types"]}`, `PushSubscription/get {"list": [{"id": "d1", "types": ["Email", "Other"]}, {"id": "d2"}]}`)
	f.one("PushSubscription/get", `{"properties": ["id", "url"]}`, `error {"type": "forbidden"}`)
	f.one("PushSubscription/get", `{"properties": ["keys"]}`, `error {"type": "forbidden"}`)
	f.one("PushSubscription/get", `{"properties": ["other"]}`, `error {"type": "invalidArguments"}`)
	f.one("PushSubscription/get", `{"accountId": "a1"}`, `error {"type": "invalidArguments"}`)
	f.one("PushSubscription/set", `{"ifInState": "1"}`, `error {"type": "invalidArguments"}`)

	for properties, wrong := range map[string]string{
		`"url": "https://push.example.com/"`:                                                                                     "deviceClientId",
		`"deviceClientId": "", "url": "https://push.example.com/"`:                                                               "deviceClientId",
		`"deviceClientId": null, "url": "https://push.example.com/"`:                                                             "deviceClientId",
		`"deviceClientId": "` + strings.Repeat("é", 256) + `"`:                                                                   "deviceClientId",
		`"deviceClientId": "a"`:                                                                                                  "url",
		`"deviceClientId": "a", "url": null`:                                                                                     "url",
		`"deviceClientId": "a", "url": "http://push.example.com/"`:                                                               "url",
		`"deviceClientId": "a", "url": "https://127.0.0.1/"`:                                                                     "url",
		`"deviceClientId": "a", "url": "https://push.example.com/", "keys": {"p256dh": "a"}`:                                     "keys",
		`"deviceClientId": "a", "url": "https://push.example.com/", "keys": "a"`:                                                 "keys",
		`"deviceClientId": "a", "url": "https://push.example.com/", "verificationCode": "a"`:                                     "verificationCode",
		`"deviceClientId": "a", "url": "https://push.example.com/", "expires": "` + in(-time.Hour) + `"`:                         "expires",
		`"deviceClientId": "a", "url": "https://push.example.com/", "expires": "tomorrow"`:                                       "expires",
		`"deviceClientId": "a", "url": "https://push.example.com/", "types": "Email"`:                                            "types",
		`"deviceClientId": "a", "url": "https://push.example.com/", "types": [""]`:                                               "types",
		`"deviceClientId": "a", "url": "https://push.example.com/", "types": [` + strings.Repeat(`"a", `, maxPushTypes) + `"a"]`: "types",
		`"deviceClientId": "a", "url": "https://push.example.com/", "id": "d7"`:                                                  "id",
		`"deviceClientId": "a", "url": "https://push.example.com/", "other": 1`:                                                  "other",
	} {
		f.one("PushSubscription/set", `{"create": {"a": {`+properties+`}}}`, `PushSubscription/set {"created": null, "notCreated": {"a": {"type": "invalidProperties", "properties": ["`+wrong+`"]}}}`)
	}

	soon := in(time.Hour)
	f.one("PushSubscription/set", `{"update": {"d1": {"expires": "`+soon+`", "types": null, "id": "d1"}, "d2": {"types": []}, "d3": {}, "#a": {}}}`,
		`PushSubscription/set {"updated": {"d1": null, "d2": null}, "notUpdated": {"d3": {"type": "notFound"}, "#a": {"type": "notFound"}}}`)
	f.one("PushSubscription/get", `{}`, `PushSubscription/get {"list": [{"id": "d1", "expires": "`+soon+`", "types": null}, {"id": "d2", "types": []}]}`)
	got = f.one("PushSubscription/set", `{"update": {"d1": {"expires": "`+in(1000*time.Hour*24)+`"}}}`, `PushSubscription/set {"updated": {"d1": {}}}`)
	if expires, err = time.Parse(utcDate, path(got, "updated", "d1", "expires").(string)); err != nil || time.Until(expires) > pushLifetime {
		t.Errorf("it is over at %v, %v", expires, err)
	}
	for _, change := range []string{`"verificationCode": "wrong"`, `"verificationCode": null`, `"url": "https://push.example.com/c"`, `"keys": null`, `"deviceClientId": "c"`, `"id": "d2"`} {
		name, _, _ := strings.Cut(strings.Trim(change, `"`), `"`)
		f.one("PushSubscription/set", `{"update": {"d1": {`+change+`}}}`, `PushSubscription/set {"updated": null, "notUpdated": {"d1": {"type": "invalidProperties", "properties": ["`+name+`"]}}}`)
	}

	// Those of somebody else are not there.
	_, other := f.request("POST", "/jmap/api", `{"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:webpush-vapid"], "methodCalls": [["PushSubscription/get", {}, "a"],
		["PushSubscription/set", {"destroy": ["d1"], "update": {"d2": {"types": null}}}, "b"]]}`, "Authorization", "Basic Z3JhY2VAZXhhbXBsZS5jb206Z3JhY2UncyBwYXNzd29yZA==")
	if path, different := differs(other, `{"methodResponses": [["PushSubscription/get", {"list": []}, "a"],
		["PushSubscription/set", {"destroyed": null, "notDestroyed": {"d1": {"type": "notFound"}}, "notUpdated": {"d2": {"type": "notFound"}}}, "b"]]}`); different {
		t.Errorf("%s differs: %s", path, other)
	}
	f.one("PushSubscription/set", `{"destroy": ["d1", "d9"]}`, `PushSubscription/set {"destroyed": ["d1"], "notDestroyed": {"d9": {"type": "notFound"}}}`)

	// There can be only so many of them, and only so many new ones in an hour.
	var made, over, limited int
	for range maxPushesPerHour {
		answer := f.call("PushSubscription/set", `{"create": {"a": {"deviceClientId": "one", "url": "https://push.example.com/a"}}}`)[1]
		switch {
		case strings.Contains(answer, `"overQuota"`):
			over++
		case strings.Contains(answer, `"rateLimit"`):
			limited++
		default:
			made++
		}
	}
	// Two were made before, and one of those is there.
	if made != store.MaxPushSubscriptions-1 || limited != 2 || made+over+limited != maxPushesPerHour {
		t.Errorf("%d were made, %d are too many and %d too fast", made, over, limited)
	}
}

// TestPush goes the whole way: from a subscription to the messages that the device reads.
func TestPush(t *testing.T) {
	f := newFixture(t)
	b, err := f.store.PushKey(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := webpush.ParseKey(b)
	if err != nil {
		t.Fatal(err)
	}
	service := testpush.New(t)
	pusher := Pusher{Store: f.store, Client: webpush.New(webpush.Options{Key: key, Dial: service.Dial, Roots: service.Roots}), Log: slog.New(slog.NewTextHandler(t.Output(), nil))}
	ctx, stop := context.WithCancel(f.ctx)
	stopped := make(chan error, 1)
	go func() { stopped <- pusher.Run(ctx) }()
	defer func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()

	next := func(want string) testpush.Message {
		t.Helper()
		m := service.Next()
		if path, different := differs(m.Content, want); different || m.Key != key.Public() {
			t.Errorf("%s differs: got %s, want %s", path, m.Content, want)
		}
		return m
	}
	// subscribe makes a device that gets messages, and gives its ID.
	subscribe := func(name, more string) string {
		t.Helper()
		made := f.one("PushSubscription/set", `{"create": {"a": {"deviceClientId": "`+name+`", "url": "https://push.example.com/`+name+`"`+more+`}}}`, `PushSubscription/set {"created": {"a": {}}}`)
		id := path(made, "created", "a", "id").(string)
		m := next(`{"@type": "PushVerification", "pushSubscriptionId": "` + id + `"}`)
		if m.Path != "/"+name || m.Header.Get("Topic") != "" {
			t.Errorf("got %+v", m)
		}
		var content struct{ VerificationCode string }
		if err := json.Unmarshal([]byte(m.Content), &content); err != nil || len(content.VerificationCode) < 20 {
			t.Fatalf("the code is %q, %v", content.VerificationCode, err)
		}
		f.one("PushSubscription/set", `{"update": {"`+id+`": {"verificationCode": "`+content.VerificationCode+`"}}}`, `PushSubscription/set {"updated": {"`+id+`": null}}`)
		f.one("PushSubscription/get", `{"ids": ["`+id+`"]}`, `PushSubscription/get {"list": [{"verificationCode": "`+content.VerificationCode+`"}]}`)
		return id
	}
	p256dh, auth := service.Keys()
	one := subscribe("one", fmt.Sprintf(`, "keys": {"p256dh": %q, "auth": %q}, "types": ["EmailDelivery", "Email"]`, p256dh, auth))

	message := f.deliver("Subject: hello\n\n")
	m := next(`{"@type": "StateChange", "changed": {"a1": {"Email": "2", "EmailDelivery": "2"}}}`)
	if !m.Encrypted || strings.Contains(m.Content, "Mailbox") || m.Header.Get("Urgency") != "high" || m.Header.Get("Topic") != "changed-9" {
		t.Errorf("got %+v", m)
	}
	// A change that it does not want to hear of, and one that it does.
	f.one("Mailbox/set", `{"accountId": "a1", "create": {"a": {"name": "work"}}}`, `Mailbox/set {}`)
	time.Sleep(pushEvery)
	f.one("Email/set", `{"accountId": "a1", "update": {"`+message+`": {"keywords/work": true}}}`, `Email/set {}`)
	if m := next(`{"changed": {"a1": {"Email": "4"}}}`); m.Header.Get("Urgency") != "" || strings.Contains(m.Content, "EmailDelivery") {
		t.Errorf("got %+v", m)
	}
	select {
	case m := <-service.Received:
		t.Errorf("it gets %+v as well", m)
	default:
	}

	// When the push service has no time it waits, and when that says that the device is gone it is.
	service.Answer(503)
	f.deliver("Subject: again\n\n")
	next(`{"changed": {"a1": {"Email": "5", "EmailDelivery": "5"}}}`)
	failed := func() bool {
		list, err := f.store.PushSubscriptions(f.ctx, 1)
		return err == nil && len(list) == 1 && list[0].Failures == 1 && list[0].Told == 4
	}
	for deadline := time.Now().Add(5 * time.Second); !failed(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it does not remember that this went wrong")
		}
	}
	f.one("PushSubscription/set", `{"destroy": ["`+one+`"]}`, `PushSubscription/set {"destroyed": ["`+one+`"]}`)
	service.Answer(201)
	subscribe("two", "")
	service.Answer(410)
	f.deliver("Subject: gone\n\n")
	if m := next(`{"changed": {"a1": {"Email": "6", "EmailDelivery": "6", "Mailbox": "6", "Thread": "6"}}}`); m.Encrypted || m.Path != "/two" {
		t.Errorf("got %+v", m)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if list, err := f.store.PushSubscriptions(f.ctx, 1); err == nil && len(list) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the device is still there")
		}
	}
}
