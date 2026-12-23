// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db_test

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/db"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

func TestParseURL(t *testing.T) {
	cfg, err := db.ParseURL("mysql://misiv:p%40ss%2Fword@db.example.com/mail")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "misiv" || cfg.Passwd != "p@ss/word" || cfg.Addr != "db.example.com:3306" || cfg.DBName != "mail" {
		t.Errorf("got %s at %s, database %s", cfg.User, cfg.Addr, cfg.DBName)
	}
	cfg, err = db.ParseURL("mysql://misiv@localhost/mail?socket=/run/mysqld/mysqld.sock")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Net != "unix" || cfg.Addr != "/run/mysqld/mysqld.sock" {
		t.Errorf("got %s %s", cfg.Net, cfg.Addr)
	}
	for _, bad := range []string{"postgresql://u:secret@h/d", "mysql://u:secret@h/", "mysql://u:secret@h/d?x=1", "mysql://u:secret%zz@h/d"} {
		if _, err := db.ParseURL(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

// DDL commits by itself, so a server that stops during a migration leaves half of it.
func TestMigrateAfterHalf(t *testing.T) {
	database := testdb.New(t)
	mysqlHistory(t, database)
	for _, statement := range []string{
		"DELETE FROM schema_migrations WHERE version >= 3", "DROP TABLE uploads", "ALTER TABLE destroyed DROP COLUMN thread_id",
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Migrate(context.Background(), database, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("SELECT d.thread_id FROM destroyed d JOIN uploads u ON u.account_id = d.account_id"); err != nil {
		t.Error(err)
	}
}

// testdb.New migrated already: a second run does nothing, and a database of a newer server
// is refused instead of used with a schema this one does not know.
func TestMigrateAgain(t *testing.T) {
	database := testdb.New(t)
	ctx := context.Background()
	if err := db.Migrate(ctx, database, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'newer', CURRENT_TIMESTAMP)"); err != nil {
		t.Fatal(err)
	}
	err := db.Migrate(ctx, database, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "newer server") {
		t.Errorf("got %v", err)
	}
}

// An account of before version 6 gets an identity for each address, the primary one first.
func TestMigrateIdentities(t *testing.T) {
	database := testdb.New(t)
	mysqlHistory(t, database)
	for _, statement := range []string{
		"DELETE FROM schema_migrations WHERE version >= 6", "DROP TABLE submissions", "DROP TABLE identities",
		"INSERT INTO domains (name, created_at) VALUES ('example.com', CURRENT_TIMESTAMP(3))",
		"INSERT INTO accounts (name, password_hash, created_at) VALUES ('Ada', '', CURRENT_TIMESTAMP(3)), ('', '', CURRENT_TIMESTAMP(3))",
		`INSERT INTO addresses (domain_id, local_part, account_id, is_primary, created_at)
			SELECT d.id, x.local_part, (SELECT MIN(id) + x.account FROM accounts), x.is_primary, CURRENT_TIMESTAMP(3) FROM domains d
			JOIN (SELECT 'info' AS local_part, 0 AS account, 0 AS is_primary UNION ALL SELECT 'ada', 0, 1 UNION ALL SELECT 'bob', 1, 1) x`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := db.Migrate(context.Background(), database, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := database.QueryRow(`SELECT GROUP_CONCAT(i.name, '<', i.email, '>' ORDER BY i.account_id, i.id) FROM identities i`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "Ada<ada@example.com>,Ada<info@example.com>,<bob@example.com>"; got != want {
		t.Errorf("got %s", got)
	}
}

// mysqlHistory skips a test of the migrations of MariaDB: PostgreSQL starts at the schema of
// version 40, in one migration.
func mysqlHistory(t *testing.T, database *sql.DB) {
	if db.DialectOf(database).Name != "mysql" {
		t.Skip("PostgreSQL has no migrations before version 40")
	}
}
