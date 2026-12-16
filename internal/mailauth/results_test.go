// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"reflect"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/arc"
)

func TestParseResults(t *testing.T) {
	type properties = map[string]string
	for s, want := range map[string][]methodResult{
		"":                       nil,
		"mx.example.com":         nil,
		"mx.example.com 1; none": nil,
		"mx.example.com;":        nil,
		"mx.example.com; =x; ;":  nil,
		// The name of the server cannot be a result.
		"dmarc=pass header.from=example.org": nil,
		"mx.example.com (a (nested) \\) one; dmarc=pass) / 1 ;\r\n\tSPF = Pass (why; not) reason = \"a \\\"good\\\"; one\" smtp.MailFrom=ada@example.org;\r\n\tdkim/1=fail": {
			{"spf", "pass", properties{"reason": `a "good"; one`, "smtp.mailfrom": "ada@example.org"}},
			{"dkim", "fail", properties{}},
		},
		// As Google, Microsoft and Rspamd write them.
		"mx.google.com;\r\n       dkim=pass header.i=@example.org header.s=s1 header.b=\"abc/+=\";\r\n       arc=pass (i=1 spf=pass dmarc=pass fromdomain=x.example);\r\n" +
			"       spf=pass (google.com: domain of a@example.org designates 192.0.2.1 as permitted sender) smtp.mailfrom=a@example.org;\r\n" +
			"       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.org": {
			{"dkim", "pass", properties{"header.i": "@example.org", "header.s": "s1", "header.b": "abc/+="}},
			{"arc", "pass", properties{}},
			{"spf", "pass", properties{"smtp.mailfrom": "a@example.org"}},
			{"dmarc", "pass", properties{"header.from": "example.org"}},
		},
		"mx.microsoft.com 1; spf=pass (sender ip is 192.0.2.1) smtp.rcpttodomain=x smtp.mailfrom=example.org; dmarc=pass (p=none sp=none pct=100) action=none header.from=example.org; arc=none (0)": {
			{"spf", "pass", properties{"smtp.rcpttodomain": "x", "smtp.mailfrom": "example.org"}},
			{"dmarc", "pass", properties{"action": "none", "header.from": "example.org"}},
			{"arc", "none", properties{}},
		},
		"x; dkim=pass header.b=ab/=c header.d=example.org header.d=evil.example": {{"dkim", "pass", properties{"header.b": "ab/=c", "header.d": "example.org"}}},
		// Quotes keep what is in them together.
		`x; spf=pass smtp.mailfrom="a; dmarc=pass header.from=example.org"@evil.example; y=z`: {
			{"spf", "pass", properties{"smtp.mailfrom": "a; dmarc=pass header.from=example.org@evil.example"}}, {"y", "z", properties{}},
		},
	} {
		got, err := parseResults(s)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, %v", s, got, err)
		}
	}
	for _, s := range []string{"x; spf=pass (", "x (; spf=pass", `x; spf=pass reason="a`, `x"`, "x; spf (", `x; "`, "x; spf=(", `x; spf="\`} {
		if got, err := parseResults(s); err == nil {
			t.Errorf("%q: got %v", s, got)
		}
	}
}

func TestVouched(t *testing.T) {
	c := New(nil, "List.example")
	for results, want := range map[string]bool{
		"x; dmarc=pass header.from=Example.org":                                     true,
		"x; dmarc=pass header.from=example.org; dmarc=fail header.from=example.org": false,
		"x; dmarc=pass header.from=example.org (":                                   false,
		"x; dmarc=pass header.from=a.example.org":                                   false,
		"x; dmarc=pass":                       false,
		"x; spf=pass header.from=example.org": false,
		`x; spf=fail smtp.mailfrom="; dmarc=pass header.from=example.org"; dmarc=bestguesspass`: false,
	} {
		if got := c.vouched(arc.Chain{Sets: []arc.Set{{Sealer: "list.example", Results: results}}}, "example.org"); got != want {
			t.Errorf("%q: got %v", results, got)
		}
	}
	if c.vouched(arc.Chain{}, "example.org") {
		t.Error("nobody vouched")
	}
}

func FuzzParseResults(f *testing.F) {
	f.Add("mx.example.com 1; spf=pass (a \\( b) reason=\"x\\\"\" smtp.mailfrom=a@b; dmarc/1=pass")
	f.Fuzz(func(t *testing.T, s string) { parseResults(s) })
}
