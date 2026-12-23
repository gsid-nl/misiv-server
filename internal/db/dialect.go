// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib" // registers pgx
	_ "modernc.org/sqlite"             // registers sqlite
)

// Dialect is what differs between the kinds of database.
type Dialect struct {
	// Name is mysql (also for MariaDB), postgres or sqlite.
	Name string
}

// Mark gives the placeholder for the nth value of a statement, counted from 1.
func (d Dialect) Mark(n int) string {
	if d.Name == "postgres" {
		return "$" + strconv.Itoa(n)
	}
	return "?"
}

// Postgres is whether this is PostgreSQL.
func (d Dialect) Postgres() bool { return d.Name == "postgres" }

// Execer is what a pool, a connection and a transaction have in common.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Insert runs an INSERT of one row and gives the id that the row got: LAST_INSERT_ID in MariaDB
// and MySQL, RETURNING id in PostgreSQL. When it inserts nothing, as INSERT IGNORE may, it gives
// sql.ErrNoRows.
func (d Dialect) Insert(ctx context.Context, e Execer, query string, args ...any) (uint64, error) {
	if d.Postgres() {
		var id uint64
		err := e.QueryRowContext(ctx, d.Ignore(query)+" RETURNING id", args...).Scan(&id)
		return id, err
	}
	res, err := e.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, sql.ErrNoRows
	}
	id, err := res.LastInsertId()
	return uint64(id), err
}

// Ignore gives PostgreSQL "INSERT ... ON CONFLICT DO NOTHING" for "INSERT IGNORE ...": a row
// with a key that is there already is left out. Other statements stay as they are.
func (d Dialect) Ignore(query string) string {
	const ignore = "INSERT IGNORE INTO "
	if !d.Postgres() || !strings.HasPrefix(query, ignore) {
		return query
	}
	return "INSERT INTO " + query[len(ignore):] + " ON CONFLICT DO NOTHING"
}

// OnDuplicate ends an INSERT that changes the row that has its key already: ON DUPLICATE KEY
// UPDATE set in MariaDB, ON CONFLICT (key) DO UPDATE SET set in PostgreSQL. In set, VALUES(c)
// is the value that the INSERT has for c, and the table goes in front of a column of the row
// that is there, which PostgreSQL wants. An empty set leaves that row as it is; in MariaDB it
// is locked then, in PostgreSQL not.
func (d Dialect) OnDuplicate(key, set string) string {
	if !d.Postgres() {
		if set == "" {
			column, _, _ := strings.Cut(key, ",")
			set = column + " = " + column
		}
		return " ON DUPLICATE KEY UPDATE " + set
	}
	if set == "" {
		return " ON CONFLICT (" + key + ") DO NOTHING"
	}
	return " ON CONFLICT (" + key + ") DO UPDATE SET " + valuesOf.ReplaceAllString(set, "EXCLUDED.$1")
}

// OnDuplicateIf is OnDuplicate where the row that is there gets the value of the INSERT for
// column only when condition holds. Only then does it count as a changed row.
func (d Dialect) OnDuplicateIf(key, table, column, condition string) string {
	if !d.Postgres() {
		return fmt.Sprintf(" ON DUPLICATE KEY UPDATE %[1]s = IF(%[2]s, VALUES(%[1]s), %[3]s.%[1]s)", column, condition, table)
	}
	return fmt.Sprintf(" ON CONFLICT (%[1]s) DO UPDATE SET %[2]s = EXCLUDED.%[2]s WHERE %[3]s", key, column, condition)
}

// ForShare ends a SELECT that locks its rows so that others can read them but not change them.
func (d Dialect) ForShare() string {
	if d.Postgres() {
		return " FOR SHARE"
	}
	return " LOCK IN SHARE MODE"
}

// ForceIndex has MariaDB use an index, which it does not always choose by itself. PostgreSQL
// has no such thing.
func (d Dialect) ForceIndex(index string) string {
	if d.Postgres() {
		return ""
	}
	return " FORCE INDEX (" + index + ")"
}

// StraightJoin is a JOIN that MariaDB does in the order of the statement.
func (d Dialect) StraightJoin() string {
	if d.Postgres() {
		return "JOIN"
	}
	return "STRAIGHT_JOIN"
}

// GroupConcat joins the values of expression in a group into one text, in the order of order,
// with separator between them. distinct leaves out the values that come more than once, and
// then order has to be expression.
func (d Dialect) GroupConcat(expression, order, separator string, distinct bool) string {
	all := ""
	if distinct {
		all = "DISTINCT "
	}
	if d.Postgres() {
		text := "CAST(" + expression + " AS TEXT)"
		if distinct {
			// PostgreSQL orders the values that it keeps.
			order = text
		}
		return "STRING_AGG(" + all + text + ", '" + separator + "' ORDER BY " + order + ")"
	}
	return "GROUP_CONCAT(" + all + expression + " ORDER BY " + order + " SEPARATOR '" + separator + "')"
}

// Lower is LOWER(expression) for every letter, also those that are not ASCII: the text columns
// of PostgreSQL have the collation "C", whose LOWER only knows ASCII.
func (d Dialect) Lower(expression string) string {
	if d.Postgres() {
		return "LOWER(" + expression + " COLLATE pg_c_utf8)"
	}
	return "LOWER(" + expression + ")"
}

// DeleteSome is a DELETE of at most limit rows, a number or a placeholder.
func (d Dialect) DeleteSome(table, where, limit string) string {
	if d.Postgres() {
		return "DELETE FROM " + table + " WHERE ctid IN (SELECT ctid FROM " + table + " WHERE " + where + " LIMIT " + limit + ")"
	}
	return "DELETE FROM " + table + " WHERE " + where + " LIMIT " + limit
}

// UpdateJoin is an UPDATE of table, a name and an alias, that reads other as well: on joins
// them. In set every column that is changed has the alias of table in front of it.
func (d Dialect) UpdateJoin(table, other, on, set, where string) string {
	if d.Postgres() {
		alias := table[strings.LastIndexByte(table, ' ')+1:]
		set = regexp.MustCompile(`(^|, )`+alias+`\.(\w+ =)`).ReplaceAllString(set, "$1$2")
		return "UPDATE " + table + " SET " + set + " FROM " + other + " WHERE " + on + " AND " + where
	}
	return "UPDATE " + table + " JOIN " + other + " ON " + on + " SET " + set + " WHERE " + where
}

var valuesOf = regexp.MustCompile(`\bVALUES\((\w+)\)`)

// OpenOther connects to another database that the server only reads from, such as that of a
// control panel: mysql://user:password@host/name (or mariadb://), postgres://user:password@host/name
// (or postgresql://, with the parameters of PostgreSQL), or sqlite:///path/to/file, which is opened
// read-only. It does not connect yet. Its errors never hold the URL, which has the password in it.
func OpenOther(databaseURL string) (*sql.DB, Dialect, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return nil, Dialect{}, errors.New("database URL: not a valid URL (percent-encode the password)")
	}
	var database *sql.DB
	var dialect Dialect
	switch u.Scheme {
	case "mysql", "mariadb":
		dialect.Name = "mysql"
		cfg, err := ParseURL(databaseURL)
		if err != nil {
			return nil, dialect, err
		}
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, dialect, err
		}
		database = sql.OpenDB(connector)
	case "postgres", "postgresql":
		dialect.Name = "postgres"
		if database, err = sql.Open("pgx", databaseURL); err != nil {
			return nil, dialect, errors.New("database URL: not one of PostgreSQL")
		}
	case "sqlite":
		dialect.Name = "sqlite"
		path := u.Path
		if path == "" {
			path = u.Opaque
		}
		if path == "" {
			return nil, dialect, errors.New("database URL: expected sqlite:///path/to/file")
		}
		file := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
		if database, err = sql.Open("sqlite", file.String()); err != nil {
			return nil, dialect, err
		}
	default:
		return nil, dialect, errors.New("database URL: expected mysql://, postgres:// or sqlite:///path")
	}
	database.SetMaxOpenConns(4)
	database.SetMaxIdleConns(2)
	database.SetConnMaxLifetime(5 * time.Minute)
	return database, dialect, nil
}
