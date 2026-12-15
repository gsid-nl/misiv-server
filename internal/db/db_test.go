// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db_test

import (
	"context"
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

// testdb.New migrated already: a second run does nothing, and a database of a newer server
// is refused instead of used with a schema this one does not know.
func TestMigrateAgain(t *testing.T) {
	database := testdb.New(t)
	ctx := context.Background()
	if err := db.Migrate(ctx, database, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'newer', NOW(3))"); err != nil {
		t.Fatal(err)
	}
	err := db.Migrate(ctx, database, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "newer server") {
		t.Errorf("got %v", err)
	}
}
