// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package clients

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func TestFromUserAgent(t *testing.T) {
	for _, test := range []struct {
		agent                           string
		program, version, os, osVersion string
	}{
		{"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Thunderbird/128.5.0", "Thunderbird", "128.5.0", "Linux", ""},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Thunderbird/128.5.1", "Thunderbird", "128.5.1", "Windows", "10/11"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Thunderbird/128.5.0", "Thunderbird", "128.5.0", "macOS", "10.15"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Chrome", "131.0.0.0", "Windows", "10/11"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86", "Edge", "131.0.2903.86", "Windows", "10/11"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1.1 Mobile/15E148 Safari/604.1", "Safari", "18.1.1", "iOS", "18.1.1"},
		{"Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1", "Chrome", "131.0.6778.73", "iPadOS", "17.6"},
		{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.81 Mobile Safari/537.36", "Chrome", "131.0.6778.81", "Android", "14"},
		{"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox", "133.0", "Linux", ""},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Chrome", "131.0.0.0", "ChromeOS", ""},
		{"Misiv/0.8.21", "Misiv", "0.8.21", "", ""},
		{"Go-http-client/1.1", "Go-http-client", "1.1", "", ""},
		{"Roundcube Webmail/1.6.9", "Roundcube Webmail", "1.6.9", "", ""},
		{"Microsoft Outlook 16.0", "Microsoft Outlook", "16.0", "", ""},
		{"Apple Mail (2.3826.300.87.4.3)", "Apple Mail", "2.3826.300.87.4.3", "macOS", ""},
		{"iPhone Mail (22B91)", "iPhone Mail", "22B91", "iOS", ""},
		{"Microsoft Windows Live Mail 16.4.3528.331", "Microsoft Windows Live Mail", "16.4.3528.331", "", ""},
		{"  ", "", "", "", ""},
		{"Mozilla/5.0 (", "", "", "", ""},
		{"K-9 Mail/6.800 (Android 14)", "K-9 Mail", "6.800", "Android", "14"},
	} {
		var c store.Client
		FromUserAgent(&c, test.agent)
		if c.Program != test.program || c.Version != test.version || c.OS != test.os || c.OSVersion != test.osVersion {
			t.Errorf("%q: %q %q %q %q, want %q %q %q %q", test.agent, c.Program, c.Version, c.OS, c.OSVersion,
				test.program, test.version, test.os, test.osVersion)
		}
	}
}

func TestFromID(t *testing.T) {
	for _, test := range []struct {
		fields                          map[string]string
		program, version, os, osVersion string
	}{
		{map[string]string{"name": "iPhone Mail", "version": "22B91", "os": "iOS", "os-version": "18.1.1 (22B91)"}, "iPhone Mail", "22B91", "iOS", "18.1.1"},
		{map[string]string{"name": "Mac OS X Mail", "version": "16.0 (3826.300.87.4.3)", "os": "Mac OS X", "os-version": "15.1 (24B83)"}, "Mac OS X Mail", "16.0", "macOS", "15.1"},
		{map[string]string{"name": "Thunderbird", "version": "128.5.0"}, "Thunderbird", "128.5.0", "", ""},
		{map[string]string{"name": "com.apple.email.maild", "version": "3901.200.71.2.2", "os": "iOS", "os-version": "27.2.1 (24B156)", "vendor": "Apple Inc",
			"event": "user-initiated"}, "Apple Mail", "3901.200.71.2.2", "iOS", "27.2.1"},
		{map[string]string{"name": "Outlook-iOS/2.0", "version": "5.2649.0 (62814022)", "vendor": "Microsoft Corporation"}, "Outlook for iOS", "5.2649.0", "iOS", ""},
		{map[string]string{"name": "iPhone Mail", "version": "22B91"}, "iPhone Mail", "22B91", "iOS", ""},
		{map[string]string{"name": "Roundcube", "version": "1.6.9", "os": "Linux", "php": "8.2.26"}, "Roundcube", "1.6.9", "Linux", ""},
		{map[string]string{"name": "Something", "os": "Haiku"}, "Something", "", "Haiku", ""},
		{map[string]string{}, "", "", "", ""},
	} {
		var c store.Client
		FromID(&c, test.fields)
		if c.Program != test.program || c.Version != test.version || c.OS != test.os || c.OSVersion != test.osVersion {
			t.Errorf("%v: %q %q %q %q, want %q %q %q %q", test.fields, c.Program, c.Version, c.OS, c.OSVersion,
				test.program, test.version, test.os, test.osVersion)
		}
	}
}

func TestConnection(t *testing.T) {
	for _, test := range []struct {
		ip       string
		implicit bool
		state    *tls.ConnectionState
		want     store.Client
	}{
		{"192.0.2.1", true, &tls.ConnectionState{Version: tls.VersionTLS13}, store.Client{Protocol: IMAP, Security: TLS, TLSVersion: "1.3", IPVersion: 4}},
		{"::ffff:192.0.2.1", false, &tls.ConnectionState{Version: tls.VersionTLS12}, store.Client{Protocol: IMAP, Security: StartTLS, TLSVersion: "1.2", IPVersion: 4}},
		{"2001:db8::1", false, nil, store.Client{Protocol: IMAP, Security: None, IPVersion: 6}},
	} {
		if got := Connection(IMAP, netip.MustParseAddr(test.ip), test.implicit, test.state); got != test.want {
			t.Errorf("%s: %+v, want %+v", test.ip, got, test.want)
		}
	}
}

type fakeStore struct {
	fail  bool
	added [][]store.ClientLogins
}

func (f *fakeStore) AddClients(_ context.Context, _ time.Time, list []store.ClientLogins) error {
	if f.fail {
		return errors.New("away")
	}
	f.added = append(f.added, list)
	return nil
}

func TestWrite(t *testing.T) {
	Take()
	thunderbird := store.Client{Protocol: IMAP, Program: "Thunderbird", Version: "128.5.0", Security: TLS, TLSVersion: "1.3", IPVersion: 4}
	Seen(7, thunderbird)
	Seen(7, thunderbird)
	Seen(8, thunderbird)
	Seen(0, thunderbird)
	long := thunderbird
	long.Program = strings.Repeat("a", 100)
	Seen(9, long)

	s := &fakeStore{fail: true}
	log := slog.New(slog.DiscardHandler)
	Write(context.Background(), s, log)
	s.fail = false
	Seen(7, thunderbird)
	Write(context.Background(), s, log)
	if len(s.added) != 1 {
		t.Fatalf("written %d times", len(s.added))
	}
	list := s.added[0]
	slices.SortFunc(list, func(a, b store.ClientLogins) int { return int(a.Account) - int(b.Account) })
	if len(list) != 3 || list[0].Account != 7 || list[0].Logins != 3 || list[1].Account != 8 || list[1].Logins != 1 {
		t.Fatalf("written %+v", list)
	}
	if len(list[2].Program) != maxProgram {
		t.Errorf("a program of %d bytes", len(list[2].Program))
	}
	if Take(); len(Take()) != 0 {
		t.Error("something is left")
	}
}
