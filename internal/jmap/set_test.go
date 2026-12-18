// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// path gives a value in an answer, or nil.
func path(v any, keys ...string) any {
	for _, key := range keys {
		switch o := v.(type) {
		case map[string]any:
			v = o[key]
		case []any:
			var i int
			fmt.Sscan(key, &i)
			if i >= len(o) {
				return nil
			}
			v = o[i]
		default:
			return nil
		}
	}
	return v
}

func (f *fixture) upload(content, contentType string) string {
	f.t.Helper()
	res, body := f.request("POST", "/jmap/upload/a1/", content, "Content-Type", contentType)
	var answer struct {
		BlobID, Type string
		Size         int
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil || res.StatusCode != 201 || answer.Type != contentType || answer.Size != len(content) {
		f.t.Fatalf("%s %s", res.Status, body)
	}
	return answer.BlobID
}

func TestMailboxSet(t *testing.T) {
	f := newFixture(t)
	got := f.one("Mailbox/set", `{"accountId": "a1", "create": {
		"a": {"name": "Inside", "parentId": "#b", "sortOrder": 3}, "b": {"name": "Work", "isSubscribed": false}, "c": {"name": "Inbox"}, "d": {"name": "Other", "role": "trash"},
		"e": {"name": "a/b"}, "f": {"parentId": "$inbox"}, "g": {"name": "x", "parentId": "#h"}, "h": {"name": "y", "parentId": "#g"}, "i": {"name": "z", "totalEmails": 1},
		"j": {"name": "k", "parentId": "#c"}, "l": {"name": "m", "role": "inbox"}, "n": {"name": "Templates", "role": "templates"}}}`,
		`Mailbox/set {"created": {"a": {"role": null, "isSubscribed": true, "totalEmails": 0}, "b": {"sortOrder": 0, "parentId": null}, "n": {}}, "updated": null, "destroyed": null,
		"notCreated": {"c": {"type": "alreadyExists", "properties": ["name"], "existingId": "$inbox"}, "d": {"type": "invalidProperties", "properties": ["role"]}, "e": {"properties": ["name"]},
			"f": {"properties": ["name"]}, "g": {"properties": ["parentId"]}, "h": {"properties": ["parentId"]}, "i": {"properties": ["totalEmails"]},
			"j": {"properties": ["parentId"]}, "l": {"properties": ["role"]}}}`)
	f.roles["inside"], f.roles["work"] = path(got, "created", "a", "id").(string), path(got, "created", "b", "id").(string)
	if _, there := path(got, "created", "a").(map[string]any)["name"]; there {
		t.Error("what the client sent is sent back")
	}
	f.one("Mailbox/get", `{"accountId": "a1", "ids": ["$inside"], "properties": ["name", "parentId", "sortOrder"]}`,
		`Mailbox/get {"list": [{"name": "Inside", "parentId": "$work", "sortOrder": 3}]}`)

	f.one("Mailbox/set", `{"accountId": "a1", "ifInState": "1", "update": {}}`, `error {"type": "stateMismatch"}`)
	f.one("Mailbox/set", `{"accountId": "a1", "ifInState": "`+got["newState"].(string)+`", "update": {"$inside": {"name": "Binnen", "parentId": null, "totalEmails": 0},
		"$work": {"parentId": "$work"}, "$inbox": {"role": "inbox", "name": "Postvak"}, "f999": {"name": "x"}, "$trash": {"totalEmails": 5}, "$sent": {"name": null}}}`,
		`Mailbox/set {"oldState": "`+got["newState"].(string)+`", "updated": {"$inside": null, "$inbox": null}, "notUpdated": {"$work": {"properties": ["parentId"]},
		"f999": {"type": "notFound"}, "$trash": {"properties": ["totalEmails"]}, "$sent": {"properties": ["name"]}}}`)

	got = f.one("Mailbox/set", `{"accountId": "a1", "create": {"twin": {"name": "Binnen", "parentId": "$work"}}}`, `Mailbox/set {"created": {"twin": {}}}`)
	twin := path(got, "created", "twin", "id").(string)
	f.one("Mailbox/set", `{"accountId": "a1", "update": {"$inside": {"parentId": "$work"}, "`+twin+`": {"parentId": null}}}`,
		`Mailbox/set {"updated": null, "notUpdated": {"$inside": {"type": "alreadyExists", "existingId": "`+twin+`"}, "`+twin+`": {"type": "alreadyExists", "existingId": "$inside"}}}`)
	f.one("Mailbox/set", `{"accountId": "a1", "destroy": ["`+twin+`"]}`, `Mailbox/set {"destroyed": ["`+twin+`"]}`)
	f.one("Mailbox/set", `{"accountId": "a1", "update": {"$inside": {"parentId": "$work"}}}`, `Mailbox/set {"updated": {"$inside": null}}`)
	f.deliver("Subject: a\n\n")
	f.one("Email/query", `{"accountId": "a1"}`, `Email/query {"ids": ["m1"]}`)
	f.one("Email/set", `{"accountId": "a1", "update": {"m1": {"mailboxIds": {"$inside": true}}}}`, `Email/set {"updated": {"m1": null}}`)
	f.one("Mailbox/set", `{"accountId": "a1", "destroy": ["$work", "$inbox", "f999", "#nothing"]}`,
		`Mailbox/set {"destroyed": null, "notDestroyed": {"$work": {"type": "mailboxHasChild"}, "$inbox": {"type": "forbidden"}, "f999": {"type": "notFound"}, "#nothing": {"type": "notFound"}}}`)
	f.one("Mailbox/set", `{"accountId": "a1", "destroy": ["$inside"]}`, `Mailbox/set {"notDestroyed": {"$inside": {"type": "mailboxHasEmail"}}}`)
	f.one("Mailbox/set", `{"accountId": "a1", "destroy": ["$work", "$inside", "$inside"], "onDestroyRemoveEmails": true}`, `Mailbox/set {"destroyed": ["$inside", "$work"], "notDestroyed": null}`)
	f.one("Email/query", `{"accountId": "a1"}`, `Email/query {"ids": []}`)
}

func TestEmailUpdate(t *testing.T) {
	f := newFixture(t)
	a, b := f.deliver("Subject: a\n\n"), f.deliver("Subject: b\n\n")
	update := func(patch, want string) map[string]any {
		t.Helper()
		return f.one("Email/set", `{"accountId": "a1", "update": {"`+a+`": `+patch+`}}`, `Email/set `+want)
	}
	is := func(want string) {
		t.Helper()
		f.one("Email/get", `{"accountId": "a1", "ids": ["`+a+`"], "properties": ["keywords", "mailboxIds"]}`, `Email/get {"list": [`+want+`]}`)
		f.one("Email/get", `{"accountId": "a1", "ids": ["`+a+`"], "properties": ["keywords", "mailboxIds"]}`, `Email/get {"list": [`+want+`]}`)
	}
	ok := `{"updated": {"` + a + `": null}, "notUpdated": null}`
	update(`{"keywords/$seen": true, "keywords/Work": true, "mailboxIds/$archive": true}`, ok)
	is(`{"keywords": {"$seen": true, "work": true}, "mailboxIds": {"$inbox": true, "$archive": true}}`)
	update(`{"keywords/$seen": null, "keywords/$flagged": true, "mailboxIds/$inbox": null}`, ok)
	is(`{"keywords": {"$flagged": true, "work": true}, "mailboxIds": {"$archive": true}}`)
	update(`{"keywords": {"$Draft": true}, "mailboxIds": {"$trash": true}}`, ok)
	is(`{"keywords": {"$draft": true}, "mailboxIds": {"$trash": true}}`)
	update(`{}`, ok)
	for patch, want := range map[string]string{
		`{"mailboxIds": {}}`:                                   `{"type": "invalidProperties", "properties": ["mailboxIds"]}`,
		`{"mailboxIds/$trash": null}`:                          `{"type": "invalidProperties", "properties": ["mailboxIds"]}`,
		`{"mailboxIds/f999": true}`:                            `{"type": "invalidProperties", "properties": ["mailboxIds"]}`,
		`{"mailboxIds/x": true}`:                               `{"type": "invalidProperties", "properties": ["mailboxIds/x"]}`,
		`{"keywords": {"a": false}}`:                           `{"type": "invalidProperties", "properties": ["keywords"]}`,
		`{"keywords/a b": true}`:                               `{"type": "invalidProperties", "properties": ["keywords/a b"]}`,
		`{"keywords/a": 1}`:                                    `{"type": "invalidProperties", "properties": ["keywords/a"]}`,
		`{"subject": "new"}`:                                   `{"type": "invalidProperties", "properties": ["subject"]}`,
		`{"keywords": {}, "keywords/a": true}`:                 `{"type": "invalidPatch"}`,
		`{"keywords/` + strings.Repeat("a", 1025) + `": true}`: `{"type": "tooManyKeywords"}`,
	} {
		update(patch, `{"updated": null, "notUpdated": {"`+a+`": `+want+`}}`)
	}
	is(`{"keywords": {"$draft": true}, "mailboxIds": {"$trash": true}}`)

	f.one("Email/set", `{"accountId": "a1", "update": {"m999": {}}, "destroy": ["`+b+`", "m999", "`+b+`"]}`,
		`Email/set {"destroyed": ["`+b+`"], "notDestroyed": {"m999": {"type": "notFound"}}, "notUpdated": {"m999": {"type": "notFound"}}}`)
	f.one("Email/set", `{"accountId": "a1", "destroy": ["m1"`+strings.Repeat(`, "m1"`, 500)+`]}`, `error {"type": "requestTooLarge"}`)
}

// When a message comes in during a change, the client must not take the new state for one it
// knows everything of.
func TestNewStateAfterChangeOfSomeoneElse(t *testing.T) {
	f := newFixture(t)
	a := f.deliver("Subject: a\n\n")
	got := f.one("Email/set", `{"accountId": "a1", "update": {"`+a+`": {"keywords/$seen": true}}}`, `Email/set {"oldState": "2", "newState": "3"}`)
	c := &call{request: &request{h: f.handler}}
	c.user.Account = 1
	ctx, result, err := c.begin(f.ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.deliver("Subject: b\n\n")
	if _, err := c.h.Store.DestroyMessages(ctx, 1, []uint64{1}); err != nil {
		t.Fatal(err)
	}
	if result.end().NewState != got["newState"] {
		t.Errorf("the new state is %s and hides the message that came in", result.NewState)
	}
}

func TestEmailCreate(t *testing.T) {
	f := newFixture(t)
	pdf := f.upload("%PDF-1.4\n\x00\xff", "application/pdf")
	image := f.upload("\x89PNG", "image/png")
	mail := f.upload("Subject: inner\n\nhello\n", "message/rfc822")
	got := f.one("Email/set", `{"accountId": "a1", "create": {"draft": {
		"mailboxIds": {"$drafts": true}, "keywords": {"$draft": true, "$seen": true}, "receivedAt": "2026-12-01T10:00:00Z",
		"from": [{"name": "Ada, \"the\" Countess", "email": "ada@example.com"}], "to": [{"name": "Zoë van den Heuvel-Müller tot Österreich en omgeving", "email": "zoe@example.org"}, {"name": null, "email": "bob@example.org"}],
		"subject": "Één café, twee cafés, 日本語 and a very long subject that does not fit on one line of a message", "sentAt": "2026-12-01T11:00:00+01:00",
		"inReplyTo": ["1@example.org"], "references": ["0@example.org", "1@example.org"], "header:X-Tags:asText": "a b", "header:List-Unsubscribe:asURLs": ["https://example.org/u"],
		"bodyValues": {"t": {"value": "Hello é\nFrom here\n\n-- \nAda"}, "h": {"value": "<p>Hello <img src=\"cid:pic\"></p>"}},
		"textBody": [{"partId": "t", "type": "text/plain"}], "htmlBody": [{"partId": "h", "type": "text/html"}],
		"attachments": [{"blobId": "`+pdf+`", "type": "application/pdf", "name": "rekening é.pdf"}, {"blobId": "`+image+`", "type": "image/png", "cid": "pic", "disposition": "inline", "name": "pic.png"},
			{"blobId": "`+mail+`", "type": "message/rfc822"}]}}}`,
		`Email/set {"created": {"draft": {}}, "notCreated": null, "oldState": "1", "newState": "2"}`)
	id, _ := path(got, "created", "draft", "id").(string)
	if id == "" || path(got, "created", "draft", "blobId") == nil || path(got, "created", "draft", "threadId") == nil || path(got, "created", "draft", "size") == nil {
		t.Fatalf("created %v", got["created"])
	}
	f.one("Email/get", `{"accountId": "a1", "ids": ["`+id+`"], "fetchAllBodyValues": true, "bodyProperties": ["partId", "type", "name", "disposition", "cid", "charset", "size"],
		"properties": ["mailboxIds", "keywords", "receivedAt", "from", "to", "subject", "sentAt", "inReplyTo", "references", "header:X-Tags:asText", "header:List-Unsubscribe:asURLs",
			"header:MIME-Version", "bodyStructure", "bodyValues", "hasAttachment", "preview"]}`,
		`Email/get {"list": [{"mailboxIds": {"$drafts": true}, "keywords": {"$draft": true, "$seen": true}, "receivedAt": "2026-12-01T10:00:00Z",
		"from": [{"name": "Ada, \"the\" Countess", "email": "ada@example.com"}], "to": [{"name": "Zoë van den Heuvel-Müller tot Österreich en omgeving", "email": "zoe@example.org"}, {"name": null, "email": "bob@example.org"}],
		"subject": "Één café, twee cafés, 日本語 and a very long subject that does not fit on one line of a message", "sentAt": "2026-12-01T11:00:00+01:00",
		"inReplyTo": ["1@example.org"], "references": ["0@example.org", "1@example.org"], "header:X-Tags:asText": "a b", "header:List-Unsubscribe:asURLs": ["https://example.org/u"],
		"header:MIME-Version": " 1.0", "hasAttachment": true, "preview": "Hello é From here -- Ada",
		"bodyValues": {"1": {"value": "Hello é\nFrom here\n\n-- \nAda", "isEncodingProblem": false}, "2": {"value": "<p>Hello <img src=\"cid:pic\"></p>"}},
		"bodyStructure": {"type": "multipart/mixed", "subParts": [{"type": "multipart/alternative", "subParts": [{"partId": "1", "type": "text/plain", "charset": "utf-8"},
			{"type": "multipart/related", "subParts": [{"partId": "2", "type": "text/html"}, {"type": "image/png", "cid": "pic", "disposition": "inline", "name": "pic.png", "size": 4}]}]},
			{"type": "application/pdf", "name": "rekening é.pdf", "disposition": "attachment", "size": 11}, {"type": "message/rfc822", "disposition": "attachment", "size": 25}]}}]}`)
	_, raw := f.request("GET", "/jmap/download/a1/"+path(got, "created", "draft", "blobId").(string)+"/x", "")
	for line := range strings.Lines(raw) {
		if !strings.HasSuffix(line, "\r\n") || len(line) > 80 {
			t.Errorf("line %q", line)
		}
	}

	// The smallest one, and a body of its own making.
	got = f.one("Email/set", `{"accountId": "a1", "create": {"a": {"mailboxIds": {"$drafts": true}}, "b": {"mailboxIds": {"$drafts": true}, "bodyValues": {"x": {"value": "hi"}},
		"bodyStructure": {"type": "multipart/mixed", "header:X-A": " 1", "subParts": [{"partId": "x", "language": ["nl", "en"], "header:X-B:asText": "é"}, {"blobId": "`+pdf+`", "type": "application/pdf"}]}}}}`,
		`Email/set {"notCreated": null}`)
	f.one("Email/get", `{"accountId": "a1", "ids": ["`+path(got, "created", "a", "id").(string)+`", "`+path(got, "created", "b", "id").(string)+`"], "bodyProperties": ["type", "language", "header:X-B:asText"],
		"properties": ["bodyStructure", "header:X-A", "from", "subject"]}`,
		`Email/get {"list": [{"bodyStructure": {"type": "text/plain"}, "from": null, "subject": null}, {"header:X-A": " 1", "bodyStructure": {"subParts": [{"type": "text/plain", "language": ["nl", "en"], "header:X-B:asText": "é"}, {"type": "application/pdf"}]}}]}`)

	for properties, want := range map[string]string{
		`"mailboxIds": {}`:                                        `"properties": ["mailboxIds"]`,
		`"mailboxIds": {"f999": true}`:                            `"properties": ["mailboxIds"]`,
		`"keywords": {"a b": true}`:                               `"properties": ["keywords"]`,
		`"receivedAt": "now"`:                                     `"properties": ["receivedAt"]`,
		`"id": "x"`:                                               `"properties": ["id"]`,
		`"headers": []`:                                           `"properties": ["headers"]`,
		`"header:Content-Type": " text/plain"`:                    `"properties": ["header:Content-Type"]`,
		`"subject": "a", "header:Subject:asText": "b"`:            `"properties": ["subject"]`,
		`"header:X": " a\r\nBcc: x"`:                              `"properties": ["header:X"]`,
		`"from": [{"email": "a@b>\r\nBcc: <c@d"}]`:                `"properties": ["from"]`,
		`"from": "ada"`:                                           `"properties": ["from"]`,
		`"sentAt": "yesterday"`:                                   `"properties": ["sentAt"]`,
		`"textBody": [{"partId": "x"}]`:                           `"properties": ["textBody"]`,
		`"bodyValues": {"x": {"value": "", "isTruncated": true}}`: `"properties": ["bodyValues"]`,
		`"bodyValues": {"x": {"value": ""}}, "htmlBody": [{"partId": "x"}]`:                       `"properties": ["htmlBody"]`,
		`"bodyStructure": {"type": "multipart/mixed"}`:                                            `"properties": ["bodyStructure"]`,
		`"bodyStructure": {"blobId": "x"}`:                                                        `"type": "blobNotFound", "notFound": ["x"]`,
		`"attachments": [{"blobId": "b` + strings.Repeat("0", 64) + `"}]`:                         `"type": "blobNotFound", "notFound": ["b` + strings.Repeat("0", 64) + `"]`,
		`"attachments": [{"blobId": "` + pdf + `", "header:Content-Transfer-Encoding": " 7bit"}]`: `"properties": ["attachments"]`,
		`"attachments": [{"blobId": "` + pdf + `", "location": "a\r\nb"}]`:                        `"properties": ["attachments"]`,
		`"subject": "` + strings.Repeat("x ", 600_000) + `"`:                                      `"type": "tooLarge"`,
	} {
		if !strings.Contains(properties, "mailboxIds") {
			properties += `, "mailboxIds": {"$drafts": true}`
		}
		if !strings.Contains(want, "type") {
			want = `"type": "invalidProperties", ` + want
		}
		f.one("Email/set", `{"accountId": "a1", "create": {"k": {`+properties+`}}}`, `Email/set {"created": null, "notCreated": {"k": {`+want+`}}}`)
	}

	// One call makes a mailbox, and the next puts a message in it and looks at that.
	answers := f.call("Mailbox/set", `{"accountId": "a1", "create": {"box": {"name": "New"}}}`,
		"Email/set", `{"accountId": "a1", "create": {"mail": {"mailboxIds": {"#box": true}, "subject": "x"}}, "update": {"#mail": {"keywords/$seen": true}}}`,
		"Email/query", `{"accountId": "a1", "filter": {"subject": "x", "hasKeyword": "$seen"}}`)
	if !strings.Contains(answers[3], `"updated":{"#mail":null}`) || !strings.Contains(answers[5], `"ids":["m`) {
		t.Error(answers)
	}
}

func TestImportAndParse(t *testing.T) {
	f := newFixture(t)
	raw := strings.ReplaceAll(fullMessage, "Received: from a\n", "Received: from a; Mon, 14 Dec 2026 08:00:00 +0000\n")
	whole := f.upload(raw, "message/rfc822") // with the line ends of Unix
	nothing := f.upload("no header,\njust text", "message/rfc822")
	got := f.one("Email/import", `{"accountId": "a1", "emails": {"a": {"blobId": "`+whole+`", "mailboxIds": {"$archive": true}, "keywords": {"$seen": true}},
		"b": {"blobId": "b00", "mailboxIds": {"$archive": true}}, "c": {"blobId": "`+whole+`", "mailboxIds": {}}, "d": {"blobId": "`+nothing+`", "mailboxIds": {"$inbox": true}}}}`,
		`Email/import {"oldState": "1", "newState": "2", "created": {"a": {}}, "notCreated": {"b": {"type": "invalidProperties", "properties": ["blobId"]}, "c": {"type": "invalidProperties"}, "d": {"type": "invalidEmail"}}}`)
	id := path(got, "created", "a", "id").(string)
	got = f.one("Email/get", `{"accountId": "a1", "ids": ["`+id+`"], "properties": ["blobId", "receivedAt", "subject", "mailboxIds", "attachments", "bodyStructure"]}`,
		`Email/get {"list": [{"receivedAt": "2026-12-14T08:00:00Z", "subject": "café in the morning", "mailboxIds": {"$archive": true}}]}`)
	if _, body := f.request("GET", "/jmap/download/a1/"+path(got, "list", "0", "blobId").(string)+"/x", ""); body != strings.ReplaceAll(raw, "\n", "\r\n") {
		t.Errorf("stored %q", body)
	}

	// A message in a message, once as it is and once in base64.
	inner := strings.ReplaceAll(fullMessage, "\n", "\r\n")
	var encoded bytes.Buffer
	w := bufio.NewWriter(&encoded)
	message.WriteBase64(w, strings.NewReader(inner))
	w.Flush()
	f.deliver("Subject: forwarded\nContent-Type: multipart/mixed; boundary=f\n\n--f\nContent-Type: message/rfc822\n\n" + fullMessage +
		"\n--f\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n" + strings.ReplaceAll(encoded.String(), "\r\n", "\n") + "\n--f--\n")
	got = f.one("Email/query", `{"accountId": "a1", "filter": {"subject": "forwarded"}}`, `Email/query {}`)
	got = f.one("Email/get", `{"accountId": "a1", "ids": ["`+path(got, "ids", "0").(string)+`"], "properties": ["attachments"]}`, `Email/get {}`)
	for i := range 2 {
		blob := path(got, "list", "0", "attachments", fmt.Sprint(i), "blobId").(string)
		parsed := f.one("Email/parse", `{"accountId": "a1", "blobIds": ["`+blob+`", "x", "`+nothing+`"], "fetchTextBodyValues": true}`,
			`Email/parse {"notFound": ["x"], "notParsable": ["`+nothing+`"], "parsed": {"`+blob+`": {"subject": "café in the morning", "from": [{"name": "Zoë"}],
			"bodyValues": {"1": {"value": "café is open\nsecond line"}}, "attachments": [{"name": "menu é.pdf", "size": 9}]}}}`)
		file := path(parsed, "parsed", blob, "attachments", "0", "blobId").(string)
		if _, body := f.request("GET", "/jmap/download/a1/"+file+"/x", ""); body != "%PDF-1.4\n" {
			t.Errorf("the file in message %d is %q", i, body)
		}
	}
	f.one("Email/parse", `{"accountId": "a1", "blobIds": ["`+whole+`"], "properties": ["id", "blobId", "size", "mailboxIds", "header:Date"]}`,
		`Email/parse {"parsed": {"`+whole+`": {"id": null, "mailboxIds": null, "blobId": "`+whole+`", "size": `+fmt.Sprint(len(raw))+`, "header:Date": " Tue, 15 Dec 2026 09:00:00 +0100"}}}`)
	f.one("Email/copy", `{"accountId": "a1", "fromAccountId": "a2", "create": {}}`, `error {"type": "fromAccountNotFound"}`)
	f.one("Email/copy", `{"accountId": "a1", "fromAccountId": "a1", "create": {}}`, `error {"type": "invalidArguments"}`)
}

func TestUpload(t *testing.T) {
	f := newFixture(t)
	blob := f.upload("a file", "text/plain; charset=utf-8")
	if _, body := f.request("GET", "/jmap/download/a1/"+blob+"/x", ""); body != "a file" {
		t.Errorf("%q", body)
	}
	for _, size := range []int{1 << 20, 1<<20 + 1} {
		res, body := f.request("POST", "/jmap/upload/a1/", strings.Repeat("x", size))
		if size <= 1<<20 && res.StatusCode != 201 || size > 1<<20 && (res.StatusCode != 413 || !strings.Contains(body, `"limit":"maxSizeUpload"`)) {
			t.Errorf("%d bytes: %s %s", size, res.Status, body)
		}
	}
	if res, _ := f.request("POST", "/jmap/upload/a2/", "x"); res.StatusCode != 404 {
		t.Errorf("another account: %s", res.Status)
	}
}

// What is written in a header is read as the same.
func TestHeaderRoundTrip(t *testing.T) {
	for _, text := range []string{
		"", "plain", "a  b   c", "=?utf-8?q?not_encoded?=", "é", strings.Repeat("日本語 ", 50) + "x", strings.Repeat("long ", 100) + "x", strings.Repeat("x", 2000), `quotes " and \ and (brackets)`,
	} {
		value, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []headerProperty{{name: "X", form: "asText"}, {name: "X", form: "asAddresses"}} {
			raw := value
			if p.form == "asAddresses" {
				if text == "" || strings.Contains(text, "  ") {
					continue
				}
				raw = fmt.Appendf(nil, `[{"name": %s, "email": "a@example.com"}, {"name": %s, "email": "b@example.com"}]`, value, value)
			}
			fields, err := p.fields(raw)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			w := bufio.NewWriter(&b)
			message.WriteField(w, fields[0].name, fields[0].value)
			w.Flush()
			for line := range strings.Lines(b.String()) {
				if len(line) > 600 || strings.TrimSpace(line) == "" && text != "" {
					t.Errorf("%.40q: line %q", text, line)
				}
			}
			h, err := message.ParseHeader(io.MultiReader(&b, strings.NewReader("\r\n")))
			if err != nil || len(h) != 1 {
				t.Fatalf("%v, %v", h, err)
			}
			switch got := p.value(h).(type) {
			case string:
				if got != text {
					t.Errorf("%q became %q", text, got)
				}
			case []emailAddress:
				if len(got) != 2 || got[0].Name == nil || *got[0].Name != text || got[1].Email != "b@example.com" {
					t.Errorf("%q became %+v", text, got)
				}
			}
		}
	}
}

func TestWriteText(t *testing.T) {
	for _, text := range []string{
		"", "a", "a\n", "a\r\nb\rc\n", "From me\n", "trailing \n\nspace ", strings.Repeat("x", 2000), "é" + strings.Repeat(" word", 300), "日本語日本語日本語", "\x00\x01", "a=b\n.\n",
	} {
		e := &newEmail{body: &newPart{mediaType: "text/plain", params: map[string]string{"charset": "utf-8"}, text: text}}
		var b bytes.Buffer
		if err := e.write(context.Background(), &b, nil); err != nil {
			t.Fatal(err)
		}
		c, err := message.Parse(bytes.NewReader(b.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(message.Decode(io.NewSectionReader(bytes.NewReader(b.Bytes()), c.Body.Start, c.Body.End-c.Body.Start), c.Body.Encoding))
		want := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n", "\r\n")
		if err != nil || string(got) != want {
			t.Errorf("%.40q became %.40q (%s), %v", text, got, c.Body.Encoding, err)
		}
		for line := range strings.Lines(b.String()) {
			if len(line) > 900 || strings.HasPrefix(line, "From ") {
				t.Errorf("%.40q: line %.40q", text, line)
			}
		}
	}
}

func TestEvents(t *testing.T) {
	f := newFixture(t)
	open := func(query string, header ...string) (next func() string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		t.Cleanup(cancel)
		r, err := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/jmap/events?"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.SetBasicAuth("ada@example.com", "ada's password")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		if res.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("%s %v", res.Status, res.Header)
		}
		lines := bufio.NewScanner(res.Body)
		return func() string {
			var event []string
			for lines.Scan() && lines.Text() != "" {
				event = append(event, lines.Text())
			}
			return strings.Join(event, "|")
		}
	}
	all := open("types=*&closeafter=no&ping=0")
	threads := open("types=Thread,Other&closeafter=state&ping=300")
	a := f.deliver("Subject: a\n\n")
	if got, want := all(), `event: state|id: 2|data: {"@type":"StateChange","changed":{"a1":{"Email":"2","EmailDelivery":"2","Mailbox":"2","Thread":"2"}}}`; got != want {
		t.Errorf("a new message: %s", got)
	}
	f.one("Email/set", `{"accountId": "a1", "update": {"`+a+`": {"keywords/work": true}}}`, `Email/set {}`)
	if got := all(); !strings.HasSuffix(got, `"changed":{"a1":{"Email":"3"}}}`) {
		t.Errorf("a keyword: %s", got)
	}
	// The stream can look after the keyword changed too: then it says the state of now, 3.
	if got := threads(); !strings.HasSuffix(got, `"changed":{"a1":{"Thread":"2"}}}`) && !strings.HasSuffix(got, `"changed":{"a1":{"Thread":"3"}}}`) {
		t.Errorf("only threads: %s", got)
	}
	if got := threads(); got != "" {
		t.Errorf("after closeafter: %s", got)
	}
	if got := open("types=Email,Mailbox&closeafter=state&ping=0", "Last-Event-ID", "2")(); !strings.HasSuffix(got, `"changed":{"a1":{"Email":"3"}}}`) {
		t.Errorf("after coming back: %s", got)
	}
	waiting := open("types=*&closeafter=no&ping=0")
	f.handler.stop()
	if got := waiting(); got != "" {
		t.Errorf("when the server stops: %s", got)
	}
	// A request that ends after the stop leaves under the lock.
	f.handler.mu.Lock()
	defer f.handler.mu.Unlock()
	if n := len(f.handler.active); n > 1 {
		t.Errorf("%d activities are left: %v", n, slices.Collect(func(yield func(activity) bool) {
			for a := range f.handler.active {
				if !yield(a) {
					return
				}
			}
		}))
	}
}
