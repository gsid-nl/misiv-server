// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"strings"
	"testing"
)

func TestSieve(t *testing.T) {
	f := newFixture(t)
	_, body := f.request("GET", "/.well-known/jmap", "")
	if path, different := differs(body, `{"capabilities": {"urn:ietf:params:jmap:sieve": {"implementation": "Misiv server"}}, "primaryAccounts": {"urn:ietf:params:jmap:sieve": "a1"},
		"accounts": {"a1": {"accountCapabilities": {"urn:ietf:params:jmap:sieve": {"maxSizeScriptName": 512, "maxNumberRedirects": 4, "notificationMethods": ["mailto"], "externalLists": null}}}}}`); different {
		t.Errorf("session: %s differs: %s", path, body)
	}
	if !strings.Contains(body, `"vacation-seconds"`) {
		t.Errorf("no extensions: %s", body)
	}

	keep := f.upload(`require "fileinto"; if header :contains "subject" "x" { fileinto "X"; }`, "application/sieve")
	wrong := f.upload("require \"fileinto\";\nfileinto;", "application/sieve")
	f.one("SieveScript/validate", `{"accountId": "a1", "blobId": "`+keep+`"}`, `SieveScript/validate {"accountId": "a1", "error": null}`)
	f.one("SieveScript/validate", `{"accountId": "a1", "blobId": "`+wrong+`"}`, `SieveScript/validate {"error": {"type": "invalidSieve", "description": "line 2: fileinto takes one argument, not 0"}}`)

	got := f.one("SieveScript/set", `{"accountId": "a1", "create": {"a": {"name": "main", "blobId": "`+keep+`"}, "b": {"name": null, "blobId": "`+keep+`"},
		"c": {"name": "bad", "blobId": "`+wrong+`"}, "d": {"name": "x\u0001"}, "e": {"name": "e", "blobId": "bnope"}, "f": {"name": "main", "blobId": "`+keep+`"}},
		"onSuccessActivateScript": "#a"}`,
		`SieveScript/set {"created": {"a": {"isActive": false}, "b": {"name": "Script 2", "isActive": false}},
		"notCreated": {"c": {"type": "invalidSieve"}, "d": {"type": "invalidProperties", "properties": ["name"]}, "e": {"type": "blobNotFound"}, "f": {"type": "alreadyExists"}}}`)
	if got == nil {
		t.FailNow()
	}
	created := got["created"].(map[string]any)
	a, b := created["a"].(map[string]any)["id"].(string), created["b"].(map[string]any)["id"].(string)
	if existing := got["notCreated"].(map[string]any)["f"].(map[string]any)["existingId"]; existing != a {
		t.Errorf("existingId %v, want %s", existing, a)
	}
	f.one("SieveScript/get", `{"accountId": "a1", "ids": null}`, `SieveScript/get {"list": [{"id": "`+a+`", "name": "main", "blobId": "`+keep+`", "isActive": false},
		{"id": "`+b+`", "name": "Script 2", "isActive": false}], "notFound": []}`)

	// All went well: now the activation is done.
	f.one("SieveScript/set", `{"accountId": "a1", "create": {"c": {"name": "third", "blobId": "`+keep+`"}}, "onSuccessActivateScript": "#c"}`,
		`SieveScript/set {"created": {"c": {"isActive": true}}, "updated": null}`)
	got = f.one("SieveScript/query", `{"accountId": "a1", "filter": {"isActive": true}}`, `SieveScript/query {"position": 0}`)
	third := got["ids"].([]any)[0].(string)
	f.one("SieveScript/set", `{"accountId": "a1", "onSuccessActivateScript": "`+a+`"}`,
		`SieveScript/set {"updated": {"`+a+`": {"isActive": true}, "`+third+`": {"isActive": false}}}`)
	f.one("SieveScript/set", `{"accountId": "a1", "destroy": ["`+a+`", "`+third+`"], "onSuccessDeactivateScript": true}`,
		`SieveScript/set {"destroyed": ["`+third+`"], "notDestroyed": {"`+a+`": {"type": "sieveIsActive"}}, "updated": null}`)
	f.one("SieveScript/query", `{"accountId": "a1", "sort": [{"property": "isActive", "isAscending": false}, {"property": "name"}]}`,
		`SieveScript/query {"ids": ["`+a+`", "`+b+`"]}`)
	f.one("SieveScript/query", `{"accountId": "a1", "filter": {"name": "SCRIPT"}}`, `SieveScript/query {"ids": ["`+b+`"]}`)

	// Renamed, with other content, and the active one deactivated.
	other := f.upload(`discard;`, "application/sieve")
	f.one("SieveScript/set", `{"accountId": "a1", "update": {"`+b+`": {"name": "renamed", "blobId": "`+other+`"}}, "onSuccessDeactivateScript": true}`,
		`SieveScript/set {"updated": {"`+b+`": null, "`+a+`": {"isActive": false}}}`)
	f.one("SieveScript/set", `{"accountId": "a1", "update": {"`+b+`": {"name": "main"}, "`+a+`": {"isActive": true}}}`,
		`SieveScript/set {"notUpdated": {"`+b+`": {"type": "alreadyExists", "existingId": "`+a+`"}, "`+a+`": {"type": "invalidProperties", "properties": ["isActive"]}}}`)
	f.one("SieveScript/get", `{"accountId": "a1", "ids": ["`+b+`", "v99"], "properties": ["name", "blobId"]}`,
		`SieveScript/get {"list": [{"id": "`+b+`", "name": "renamed", "blobId": "`+other+`"}], "notFound": ["v99"]}`)
	res, content := f.request("GET", "/jmap/download/a1/"+other+"/s.sieve?type=application/sieve", "")
	if res.StatusCode != 200 || content != "discard;" {
		t.Errorf("download %s %q", res.Status, content)
	}
	f.one("SieveScript/changes", `{"accountId": "a1", "sinceState": "1"}`, `SieveScript/changes {"created": ["`+a+`", "`+b+`"], "updated": []}`)
}
