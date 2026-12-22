// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

func TestQuota(t *testing.T) {
	for extra, want := range map[string]int64{
		"":                                   0,
		"userdb_quota_rule=*:storage=1G":     1 << 30,
		"userdb_quota_rule=*:storage=2048":   2 << 20,
		"quota_rule=*:bytes=5000 other=x":    5000,
		"userdb_quota_rule=*:storage=0":      0,
		"userdb_quota_rule=Trash:storage=1G": 0,
	} {
		if got, err := quotaOf(extra); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", extra, got, err, want)
		}
	}
	if _, err := quotaOf("userdb_quota_rule=*:storage=lots"); err == nil {
		t.Error("lots is a size")
	}
}

// Accounts and aliases of Dovecot and Postfix, imported twice.
func TestImportAccounts(t *testing.T) {
	ctx := context.Background()
	disk, err := blob.NewDisk(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(testdb.New(t), disk, changes.NewHub())
	dir := t.TempDir()
	users := filepath.Join(dir, "users")
	writeFile(t, users, "# Dovecot\n"+
		"ada@example.com:{BLF-CRYPT}$2y$05$ACTljjeqRDalvgRiT/C2iuWFs1SXBtbXRJ2mW8kmDB.luxj8g9epC:5000:5000:Ada Lovelace:/var/vmail/example.com/ada::userdb_quota_rule=*:storage=1G\n"+
		"bob@example.org:{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1\n")
	var out bytes.Buffer
	if err := importAccounts(ctx, s, users, &out); err != nil || out.String() != "2 accounts added, 0 changed\n" {
		t.Fatalf("%v: %s", err, out.String())
	}
	ada, err := s.Account(ctx, address.Address{Local: "ada", Domain: "example.com"})
	if err != nil || ada.Name != "Ada Lovelace" || ada.Quota != 1<<30 || !ada.HasPassword {
		t.Errorf("ada: %+v, %v", ada, err)
	}
	a := auth.New(s, slog.New(slog.DiscardHandler))
	from := netip.MustParseAddr("192.0.2.1")
	if _, err := a.Login(ctx, "imap", from, "bob@example.org", "Hello world!"); err != nil {
		t.Errorf("bob: %v", err)
	}
	// Bob has an Argon2id hash now, ada changed hers on the old server.
	writeFile(t, users, "ada@example.com:{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1:::Ada::\n"+
		"bob@example.org:{SHA512-CRYPT}$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.\n")
	out.Reset()
	if err := importAccounts(ctx, s, users, &out); err != nil || out.String() != "0 accounts added, 1 changed, 1 kept the password they have here\n" {
		t.Errorf("again: %v: %s", err, out.String())
	}
	if _, err := a.Login(ctx, "imap", from, "ada@example.com", "Hello world!"); err != nil {
		t.Errorf("ada with the new password: %v", err)
	}
	if _, err := a.Login(ctx, "imap", from, "bob@example.org", "Hello world!"); err != nil {
		t.Errorf("bob keeps his: %v", err)
	}
	writeFile(t, users, "ada@example.com:{SSHA}abc\n")
	if err := importAccounts(ctx, s, users, &out); err == nil || !strings.Contains(err.Error(), "users:1: ada@example.com") {
		t.Errorf("a hash that is not known: %v", err)
	}

	aliases := filepath.Join(dir, "virtual")
	writeFile(t, aliases, "info@example.com    ada@example.com\n"+
		"sales@example.com   ada@example.com, bob@example.org\n"+
		"ada@example.com     ada@example.com,ada@elsewhere.example\n"+
		"bob@example.org     bob@elsewhere.example\n"+
		"@example.com        ada@example.com\n"+
		"@example.org        ada@example.com bob@example.org\n"+
		"@example.net        @example.com\n"+
		"@unknown.example    @example.com\n")
	if err := s.AddDomain(ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := importAliases(ctx, s, aliases, &out); err != nil || out.String() != "@example.org: skipped: the mail of unknown addresses goes to one account here\n"+
		"@unknown.example: skipped: domain unknown.example: not found\n1 aliases and 4 forwards added, 1 alias domains set, 2 lines skipped\n" {
		t.Errorf("%v: %s", err, out.String())
	}
	out.Reset()
	if err := importAliases(ctx, s, aliases, &out); err != nil || !strings.Contains(out.String(), "0 aliases and 0 forwards added, 2 lines skipped") {
		t.Errorf("again: %v: %s", err, out.String())
	}
	ada, err = s.Account(ctx, address.Address{Local: "ada", Domain: "example.com"})
	if err != nil || !slices.Contains(ada.Aliases, address.Address{Local: "info", Domain: "example.com"}) {
		t.Errorf("ada: %+v, %v", ada, err)
	}
	var list bytes.Buffer
	if err := listForwards(ctx, s, "", &list); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ada@example.com to ada@elsewhere.example, its own mailbox", "bob@example.org to bob@elsewhere.example\n", "sales@example.com to "} {
		if !strings.Contains(list.String(), want) {
			t.Errorf("forwards: %s", list.String())
		}
	}
}
