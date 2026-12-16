// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import "testing"

func TestVacation(t *testing.T) {
	f := newSender(t)
	ask := func(method, args, want string) {
		t.Helper()
		_, body := f.request("POST", "/jmap/api", `{"using": ["urn:ietf:params:jmap:vacationresponse"], "methodCalls": [["VacationResponse/`+method+`", {"accountId": "a1"`+args+`}, "0"]]}`)
		if path, different := differs(body, `{"methodResponses": [["VacationResponse/`+method+`", `+want+`, "0"]]}`); different {
			t.Errorf("%s %s: %s differs: %s", method, args, path, body)
		}
	}
	_, body := f.request("GET", "/.well-known/jmap", "")
	if path, different := differs(body, `{"capabilities": {"urn:ietf:params:jmap:vacationresponse": {}}, "primaryAccounts": {"urn:ietf:params:jmap:vacationresponse": "a1"},
		"accounts": {"a1": {"accountCapabilities": {"urn:ietf:params:jmap:vacationresponse": {}}}}}`); different {
		t.Errorf("session: %s differs: %s", path, body)
	}

	ask("get", ``, `{"state": "1", "notFound": [], "list": [{"id": "singleton", "isEnabled": false, "fromDate": null, "toDate": null, "subject": null, "textBody": null, "htmlBody": null}]}`)
	ask("set", `, "update": {"singleton": {"isEnabled": true, "fromDate": "2026-12-24T17:00:00Z", "toDate": "2027-01-04T09:00:00+01:00", "subject": "Café", "textBody": "I am away.\nAda"}}`,
		`{"oldState": "1", "newState": "2", "updated": {"singleton": null}, "notUpdated": null}`)
	ask("get", `, "ids": ["singleton", "x"]`, `{"state": "2", "notFound": ["x"], "list": [{"isEnabled": true, "fromDate": "2026-12-24T17:00:00Z", "toDate": "2027-01-04T08:00:00Z",
		"subject": "Café", "textBody": "I am away.\nAda", "htmlBody": null}]}`)
	// What is not given stays as it is.
	ask("set", `, "update": {"singleton": {"subject": null, "htmlBody": "<p>Away</p>"}}, "ifInState": "2"`, `{"updated": {"singleton": null}}`)
	ask("get", `, "properties": ["subject", "textBody", "htmlBody"]`, `{"list": [{"id": "singleton", "subject": null, "textBody": "I am away.\nAda", "htmlBody": "<p>Away</p>"}]}`)

	for properties, wrong := range map[string]string{
		`"isEnabled": null`:                       `["isEnabled"]`,
		`"isEnabled": "yes"`:                      `["isEnabled"]`,
		`"fromDate": "tomorrow"`:                  `["fromDate"]`,
		`"toDate": 5`:                             `["toDate"]`,
		`"toDate": "2026-12-24T17:00:00Z"`:        `["fromDate", "toDate"]`,
		`"subject": "a\nb"`:                       `["subject"]`,
		`"textBody": 1`:                           `["textBody"]`,
		`"days": 1`:                               `["days"]`,
		`"id": "other"`:                           `["id"]`,
		`"isEnabled": false, "id": "singleton/x"`: `["id"]`,
	} {
		ask("set", `, "update": {"singleton": {`+properties+`}}`, `{"oldState": "3", "newState": "3", "updated": null, "notUpdated": {"singleton": {"type": "invalidProperties", "properties": `+wrong+`}}}`)
	}
	ask("set", `, "create": {"a": {"isEnabled": true}}, "update": {"other": {}}, "destroy": ["singleton"]`, `{"created": null, "destroyed": null,
		"notCreated": {"a": {"type": "singleton"}}, "notUpdated": {"other": {"type": "notFound"}}, "notDestroyed": {"singleton": {"type": "singleton"}}}`)
	f.one("Email/get", `{"accountId": "a1", "ids": []}`, `Email/get {"state": "3"}`)
}
