// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

import (
	"reflect"
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	for in, want := range map[string]string{
		"<>":                                    "",
		"<ada@example.com>":                     "ada@example.com",
		"  <ada@example.com>  ":                 "ada@example.com",
		"ada@example.com":                       "ada@example.com",
		"ada@example.com SIZE=1":                "ada@example.com",
		"<@a.example,@b.example:ada@c.example>": "ada@c.example",
		"<ada..b.@example.com>":                 "ada..b.@example.com",
		"<é@bücher.example>":                    "é@bücher.example",
		"<ada@[192.0.2.1]>":                     "ada@[192.0.2.1]",
		"<ada@[IPv6:2001:db8::1]>":              "ada@[IPv6:2001:db8::1]",
		`<"ada"@example.com>`:                   "ada@example.com",
		`<"a b>@\"c"@example.com>`:              `"a b>@\"c"@example.com`,
		"<Postmaster>":                          "Postmaster",
		"<bounce+ada=example.com@example.org>":  "bounce+ada=example.com@example.org",
		"":                                      "error",
		"<":                                     "error",
		"<ada>":                                 "error",
		"<@example.com>":                        "error",
		"<ada@>":                                "error",
		"<ada@example.com":                      "error",
		"<ada@example.com>SIZE=1":               "error",
		"<ada@exa mple.com>":                    "error",
		"<a b@example.com>":                     "error",
		"<a>b@example.com>":                     "error",
		"<ada@example.com<b>":                   "error",
		"<ada@b@example.com>":                   "error",
		"<ada@example.com >":                    "error",
		`<"a"b@example.com>`:                    "error",
		`<"a\"@example.com>`:                    "error",
		"<ada@[192.0.2.1>":                      "error",
		"<ada@[a b]>":                           "error",
		"<ada@example.com> SIZE=1 size=2":       "error",
		"<" + strings.Repeat("a", 320) + "@example.com>": "error",
	} {
		got, _, err := path(in)
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestParameters(t *testing.T) {
	for in, want := range map[string]any{
		"":                                  MailOptions{},
		"SIZE=10 BODY=8bitmime":             MailOptions{Size: 10},
		"smtputf8 body=7BIT":                MailOptions{UTF8: true},
		"RET=hdrs ENVID=a+2Bb+3D AUTH=<>":   MailOptions{HeaderOnly: true, EnvelopeID: "a+b="},
		"RET=FULL":                          MailOptions{},
		"SIZE":                              errParameter,
		"SIZE=-1":                           errParameter,
		"SIZE=+1":                           errParameter,
		"SIZE=99999999999999999999":         errParameter,
		"BODY=BINARYMIME":                   errParameter,
		"SMTPUTF8=1":                        errParameter,
		"RET=ALL":                           errParameter,
		"ENVID=":                            errParameter,
		"ENVID=a+0D+0AX":                    errParameter,
		"ENVID=a+2":                         errParameter,
		"ENVID=" + strings.Repeat("a", 101): errParameter,
		"XYZ=1":                             errNoParameter,
	} {
		_, parameters, err := path("<a@example.com> " + in)
		if err != nil {
			t.Fatal(in, err)
		}
		check(t, in, want, func() (any, error) { return mailOptions(parameters, true) })
		if strings.Contains(in, "RET") || strings.Contains(in, "ENVID") {
			check(t, in, errNoParameter, func() (any, error) {
				delete(parameters, "AUTH")
				if len(parameters) > 1 {
					delete(parameters, "RET")
				}
				return mailOptions(parameters, false)
			})
		}
	}
	for in, want := range map[string]any{
		"":                                    RcptOptions{},
		"NOTIFY=never":                        RcptOptions{Notify: &Notify{}},
		"NOTIFY=SUCCESS,delay":                RcptOptions{Notify: &Notify{Success: true, Delay: true}},
		"NOTIFY=FAILURE ORCPT=rfc822;a+2Bb@c": RcptOptions{Notify: &Notify{Failure: true}, Original: "rfc822;a+b@c"},
		"ORCPT=utf-8;é@example.com":           RcptOptions{},
		"NOTIFY=":                             errParameter,
		"NOTIFY=NEVER,DELAY":                  errParameter,
		"ORCPT=a@example.com":                 errParameter,
		"ORCPT=rfc822;":                       errParameter,
		"ORCPT=rfc822;a+0Ab":                  errParameter,
		"SIZE=1":                              errNoParameter,
	} {
		_, parameters, err := path("<a@example.com> " + in)
		if err != nil {
			t.Fatal(in, err)
		}
		check(t, in, want, func() (any, error) { return rcptOptions(parameters, true) })
		if in != "" {
			check(t, in, errNoParameter, func() (any, error) { return rcptOptions(parameters, false) })
		}
	}
}

// check compares a result, or the error when that is what it must be.
func check(t *testing.T, name string, want any, do func() (any, error)) {
	t.Helper()
	got, err := do()
	if a, ok := want.(*Answer); ok {
		if err != a {
			t.Errorf("%s: got %v, %v, want the answer %v", name, got, err, a)
		}
		return
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %+v, %v, want %+v", name, got, err, want)
	}
}
