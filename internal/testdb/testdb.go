// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package testdb gives every test an empty database of its own, with the schema, on the
// server in MISIV_TEST_DATABASE_URL (scripts/test-db.sh starts one).
package testdb

import (
	"context"
	"crypto/rand"
	"database/sql"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/db"
)

// New makes a database that is dropped when the test ends.
func New(t testing.TB) *sql.DB {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, Empty(t), 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := db.Migrate(ctx, database, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	return database
}

// Empty makes a database without the schema, which is dropped when the test ends, and gives its
// URL.
func Empty(t testing.TB) string {
	t.Helper()
	server := os.Getenv("MISIV_TEST_DATABASE_URL")
	if server == "" {
		// As in CI: the tests with a database run before the commit, see scripts/check.sh.
		t.Skip("MISIV_TEST_DATABASE_URL is not set: start a database with scripts/test-db.sh")
	}
	ctx := context.Background()
	root, err := db.Open(ctx, server, 2)
	if err != nil {
		t.Fatal(err)
	}
	name := "misiv_test_" + strings.ToLower(rand.Text()[:12])
	create, drop := "CREATE DATABASE "+name+" CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", "DROP DATABASE "+name
	if db.DialectOf(root).Name == "postgres" {
		// A connection that a test left open does not keep it.
		create, drop = "CREATE DATABASE "+name, "DROP DATABASE "+name+" WITH (FORCE)"
	}
	if _, err := root.ExecContext(ctx, create); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := root.Exec(drop); err != nil {
			t.Error(err)
		}
		root.Close()
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}
