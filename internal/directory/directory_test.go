// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package directory

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testblobs"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// secret is a hash of Dovecot for the password "secret".
const secret = "{BLF-CRYPT}$2y$05$ACTljjeqRDalvgRiT/C2iuWFs1SXBtbXRJ2mW8kmDB.luxj8g9epC"

// panel is the database of a control panel, with tables as Vantage CP has them.
type panel struct {
	url string
	// prefix comes before the names of the tables.
	prefix string
	db     *sql.DB
}

func sqlitePanel(t *testing.T) panel {
	path := filepath.Join(t.TempDir(), "panel.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return panel{url: "sqlite://" + path, db: database}
}

func mysqlPanel(t *testing.T) panel {
	url := testdb.Empty(t)
	database, _, err := db.OpenOther(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return panel{url: url, db: database}
}

// postgresPanel needs a PostgreSQL in MISIV_TEST_POSTGRES_URL, such as
// postgres://postgres:test@127.0.0.1:54322/postgres.
func postgresPanel(t *testing.T) panel {
	url := os.Getenv("MISIV_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("MISIV_TEST_POSTGRES_URL is not set")
	}
	database, _, err := db.OpenOther(url)
	if err != nil {
		t.Fatal(err)
	}
	schema := "misiv_test_" + strings.ToLower(rand.Text()[:12])
	if _, err := database.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := database.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
		database.Close()
	})
	return panel{url: url, prefix: schema + ".", db: database}
}

func mustVerify(t *testing.T, hash, pw string) bool {
	t.Helper()
	ok, err := password.Verify(hash, pw)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func (p panel) exec(t *testing.T, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := p.db.Exec(strings.ReplaceAll(statement, "{p}", p.prefix)); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func TestDirectory(t *testing.T) {
	for name, open := range map[string]func(*testing.T) panel{"sqlite": sqlitePanel, "mysql": mysqlPanel, "postgres": postgresPanel} {
		t.Run(name, func(t *testing.T) { testDirectory(t, open(t)) })
	}
}

func testDirectory(t *testing.T, p panel) {
	ctx := context.Background()
	database := testdb.New(t)
	s := store.New(database, testblobs.New(t, database, t.TempDir()), changes.NewHub())
	p.exec(t,
		"CREATE TABLE {p}mail_domain (domain_name VARCHAR(255) NOT NULL, active BOOLEAN NOT NULL)",
		`CREATE TABLE {p}mail_user (email VARCHAR(255) NOT NULL, password VARCHAR(255) NOT NULL, name VARCHAR(255) NULL, quota_mb INTEGER NOT NULL,
			active BOOLEAN NOT NULL, disable_imap BOOLEAN NOT NULL, disable_smtp BOOLEAN NOT NULL, forward_to TEXT NULL, forward_keep_copy BOOLEAN NOT NULL)`,
		"CREATE TABLE {p}mail_alias (source VARCHAR(255) NOT NULL, destination TEXT NOT NULL, active BOOLEAN NOT NULL)",
		"INSERT INTO {p}mail_domain VALUES ('example.org', TRUE), ('old.example', FALSE), ('alias.example', TRUE)",
		`INSERT INTO {p}mail_user VALUES ('ada@example.org', '`+secret+`', 'Ada', 10, TRUE, FALSE, FALSE, NULL, TRUE),
			('Bob@Example.org', '`+secret+`', NULL, 0, FALSE, TRUE, FALSE, 'x@elsewhere.example, y@elsewhere.example', FALSE),
			('carl@old.example', '`+secret+`', NULL, 0, TRUE, FALSE, FALSE, NULL, TRUE)`,
		`INSERT INTO {p}mail_alias VALUES ('info@example.org', 'ada@example.org', TRUE), ('@example.org', 'ada@example.org', TRUE),
			('team@example.org', 'ada@example.org
bob@example.org', TRUE), ('old@example.org', 'ada@example.org', FALSE), ('@alias.example', ' @example.org', TRUE)`,
	)
	c := config.Directory{
		URL: p.url, Interval: time.Minute,
		Domains: config.DirectoryDomains{Table: p.prefix + "mail_domain", Name: "domain_name", Where: "active"},
		Accounts: config.DirectoryAccounts{
			Table: p.prefix + "mail_user", Address: "email", Password: "password", Name: "name", Quota: "quota_mb * 1048576",
			Suspended: "NOT active", NoReading: "disable_imap", NoSending: "disable_smtp", Forward: "forward_to", Keep: "forward_keep_copy",
		},
		Aliases: config.DirectoryAliases{Table: p.prefix + "mail_alias", Address: "source", Destination: "destination", Where: "active"},
	}
	var logged bytes.Buffer
	d, err := Open(ctx, c, s, slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s.SetDirectory(d.Refresh)
	r, err := d.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Error(), "carl@old.example") {
		t.Errorf("skipped: %v", r.Skipped)
	}
	parse := func(text string) address.Address {
		a, err := address.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	ada, err := s.Account(ctx, parse("ada@example.org"))
	if err != nil || ada.Name != "Ada" || ada.Quota != 10<<20 || ada.Suspended || !ada.FromDirectory || !slices.Equal(ada.Aliases, []address.Address{parse("info@example.org")}) {
		t.Errorf("ada: %+v, %v", ada, err)
	}
	bob, err := s.Account(ctx, parse("bob@example.org"))
	if err != nil || !bob.Suspended || !bob.NoReading || bob.NoSending || bob.Quota != 0 {
		t.Errorf("bob: %+v, %v", bob, err)
	}
	if f, err := s.Forwarding(ctx, parse("bob@example.org")); err != nil || f.Keep || len(f.To) != 2 {
		t.Errorf("forwards of bob: %+v, %v", f, err)
	}
	if route, err := s.Route(ctx, parse("someone@example.org"), 10, false); err != nil || !slices.Equal(route.Accounts, []uint64{ada.ID}) {
		t.Errorf("catch-all: %+v, %v", route, err)
	}
	if f, err := s.Forwarding(ctx, parse("team@example.org")); err != nil || len(f.To) != 2 {
		t.Errorf("team: %+v, %v", f, err)
	}
	if _, err := s.Account(ctx, parse("old@example.org")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old: %v", err)
	}
	if domain, err := s.Domain(ctx, "alias.example"); err != nil || domain.AliasOf != "example.org" {
		t.Errorf("alias domain: %+v, %v", domain, err)
	}
	for _, to := range []string{"info@alias.example", "someone@alias.example"} {
		if route, err := s.Route(ctx, parse(to), 10, false); err != nil || !slices.Equal(route.Accounts, []uint64{ada.ID}) {
			t.Errorf("%s: %+v, %v", to, route, err)
		}
	}
	if r, err := d.Sync(ctx, false); err != nil || r.Any() {
		t.Errorf("again: %+v, %v", r, err)
	}

	// A new account in the panel gets mail at once, and logs in with its password.
	p.exec(t, "INSERT INTO {p}mail_user VALUES ('dave@example.org', '"+secret+"', NULL, 0, TRUE, FALSE, FALSE, NULL, TRUE)")
	if route, err := s.Route(ctx, parse("dave@example.org"), 10, false); err != nil || len(route.Accounts) != 1 || route.Accounts[0] == ada.ID {
		t.Errorf("dave: %+v, %v", route, err)
	}
	logins := auth.New(s, slog.New(slog.DiscardHandler))
	from := netip.MustParseAddr("192.0.2.1")
	if _, err := logins.Login(ctx, "imap", from, "dave@example.org", "secret"); err != nil {
		t.Error(err)
	}
	// And a new password at once too.
	p.exec(t, "UPDATE {p}mail_user SET password = '{PLAIN}new' WHERE email = 'dave@example.org'")
	if _, err := logins.Login(ctx, "imap", from, "dave@example.org", "new"); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if c, err := s.Login(ctx, "dave", "example.org"); err != nil || c.PasswordHash == "" || mustVerify(t, c.PasswordHash, "secret") {
		t.Errorf("the old password still works: %+v, %v", c, err)
	}
	// A new account gets its mail at once also in the alias domain, and logs in with it.
	p.exec(t, "INSERT INTO {p}mail_user VALUES ('eve@example.org', '"+secret+"', NULL, 0, TRUE, FALSE, FALSE, NULL, TRUE)")
	if route, err := s.Route(ctx, parse("eve@alias.example"), 10, false); err != nil || len(route.Accounts) != 1 || route.Accounts[0] == ada.ID {
		t.Errorf("eve: %+v, %v", route, err)
	}
	if _, err := logins.Login(ctx, "imap", from, "eve@alias.example", "secret"); err != nil {
		t.Errorf("eve in the alias domain: %v", err)
	}
	// The panel stops it being an alias.
	p.exec(t, "UPDATE {p}mail_alias SET active = FALSE WHERE source = '@alias.example'")
	if r, err := d.Sync(ctx, false); err != nil || r.Changed != 1 {
		t.Errorf("no alias any more: %+v, %v", r, err)
	}
	if _, err := s.Route(ctx, parse("info@alias.example"), 10, false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("info@alias.example after: %v", err)
	}
	if d.Refresh(ctx, parse("nobody@example.org")) {
		t.Error("nobody changed something")
	}
	// An alias in another domain, of an account that the server has.
	p.exec(t, "INSERT INTO {p}mail_domain VALUES ('other.example', TRUE)", "INSERT INTO {p}mail_alias VALUES ('help@other.example', 'ada@example.org', TRUE)")
	if route, err := s.Route(ctx, parse("help@other.example"), 10, false); err != nil || !slices.Equal(route.Accounts, []uint64{ada.ID}) {
		t.Errorf("help@other.example: %+v, %v", route, err)
	}
	if strings.Contains(logged.String(), "ada@example.org: the directory does not have its domain") {
		t.Errorf("ada was skipped: %s", logged.String())
	}
}
