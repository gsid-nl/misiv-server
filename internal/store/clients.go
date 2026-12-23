// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Client is a mail program that logged in, and how it connected. A field that is empty is not
// known.
type Client struct {
	// Protocol is imap, jmap, submission or managesieve.
	Protocol string
	// Program, Version, OS and OSVersion are what the program says it is (see package clients).
	Program, Version, OS, OSVersion string
	// Security is tls (from the start), starttls or none, and TLSVersion 1.3, 1.2 and so on.
	Security, TLSVersion string
	// IPVersion is 4 or 6.
	IPVersion int
}

// ClientLogins is how often an account logged in with a client.
type ClientLogins struct {
	Account uint64
	Client
	Logins int64
}

func compareClients(a, b Client) int {
	return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Program, b.Program), cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.OS, b.OS), cmp.Compare(a.OSVersion, b.OSVersion), cmp.Compare(a.Security, b.Security),
		cmp.Compare(a.TLSVersion, b.TLSVersion), cmp.Compare(a.IPVersion, b.IPVersion))
}

// AddClients adds the logins of a day. Those of an account that is gone are left out.
func (s *Store) AddClients(ctx context.Context, day time.Time, list []ClientLogins) error {
	var ids []any
	here := map[uint64]bool{}
	for _, l := range list {
		if _, listed := here[l.Account]; !listed {
			here[l.Account] = false
			ids = append(ids, l.Account)
		}
	}
	for part := range slices.Chunk(ids, statsMax) {
		rows, err := s.db.QueryContext(ctx, "SELECT id FROM accounts WHERE id IN ("+marks(len(part), "?")+")", part...)
		if err != nil {
			return err
		}
		if err := scanAll(rows, func() error {
			var id uint64
			err := rows.Scan(&id)
			here[id] = true
			return err
		}); err != nil {
			return err
		}
	}
	list = slices.DeleteFunc(slices.Clone(list), func(l ClientLogins) bool { return !here[l.Account] || l.Logins <= 0 })
	// In the order of the keys, so two servers that add at the same time do not wait for each
	// other in a circle.
	slices.SortFunc(list, func(a, b ClientLogins) int {
		return cmp.Or(cmp.Compare(a.Account, b.Account), compareClients(a.Client, b.Client))
	})
	date := day.UTC().Format(time.DateOnly)
	for part := range slices.Chunk(list, statsMax) {
		args := make([]any, 0, 11*len(part))
		for _, l := range part {
			args = append(args, date, l.Account, l.Protocol, l.Program, l.Version, l.OS, l.OSVersion, l.Security, l.TLSVersion, l.IPVersion, l.Logins)
		}
		if _, err := s.exec(ctx, "INSERT INTO client_days (day, account_id, protocol, program, version, os, os_version, security, tls_version, ip_version, logins) VALUES "+
			marks(len(part), "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")+s.dialect.OnDuplicate("day, account_id, protocol, program, version, os, os_version, security, tls_version, ip_version", "logins = client_days.logins + VALUES(logins)"), args...); err != nil {
			return err
		}
	}
	return nil
}

// ClientColumns are what clients can be counted by.
var ClientColumns = []string{"protocol", "program", "version", "os", "os_version", "security", "tls_version", "ip_version"}

// ClientCount is how many accounts logged in with something, and how often.
type ClientCount struct {
	// Values are those of the columns that were asked for, in that order.
	Values   []string
	Accounts int64
	Logins   int64
}

// ClientCounts counts the accounts and logins from from up to and with to, for the accounts of a
// domain or of all of them when it is empty, for each value of the columns by (see
// ClientColumns). Without columns it gives the totals. The most accounts come first.
func (s *Store) ClientCounts(ctx context.Context, domain string, from, to time.Time, by ...string) ([]ClientCount, error) {
	columns := make([]string, len(by))
	for i, name := range by {
		if !slices.Contains(ClientColumns, name) {
			return nil, fmt.Errorf("clients cannot be counted by %q", name)
		}
		columns[i] = "CONCAT(c." + name + ", '')"
	}
	query := "SELECT " + strings.Join(append(slices.Clone(columns), "COUNT(DISTINCT c.account_id)", "COALESCE(SUM(c.logins), 0)"), ", ") + " FROM client_days c"
	args := []any{}
	if domain != "" {
		query += " JOIN addresses a ON a.account_id = c.account_id AND a.is_primary = 1 JOIN domains d ON d.id = a.domain_id AND d.name = ?"
		args = append(args, domain)
	}
	query += " WHERE c.day BETWEEN ? AND ?"
	args = append(args, from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
	if len(columns) > 0 {
		query += " GROUP BY " + strings.Join(columns, ", ") + " ORDER BY COUNT(DISTINCT c.account_id) DESC, SUM(c.logins) DESC, " + strings.Join(columns, ", ")
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var list []ClientCount
	err = scanAll(rows, func() error {
		count := ClientCount{Values: make([]string, len(columns))}
		into := make([]any, 0, len(columns)+2)
		for i := range count.Values {
			into = append(into, &count.Values[i])
		}
		if err := rows.Scan(append(into, &count.Accounts, &count.Logins)...); err != nil {
			return err
		}
		list = append(list, count)
		return nil
	})
	return list, err
}

// AccountClient is a client that an account logged in with, over a number of days.
type AccountClient struct {
	Client
	// First and Last are the first and the last day.
	First, Last time.Time
	Logins      int64
}

// AccountClients gives the clients that an account logged in with from from up to and with to,
// the one used last first.
func (s *Store) AccountClients(ctx context.Context, account uint64, from, to time.Time) ([]AccountClient, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT protocol, program, version, os, os_version, security, tls_version, ip_version,
			CAST(MIN(day) AS CHAR(10)), CAST(MAX(day) AS CHAR(10)), SUM(logins)
		FROM client_days WHERE account_id = ? AND day BETWEEN ? AND ?
		GROUP BY protocol, program, version, os, os_version, security, tls_version, ip_version
		ORDER BY MAX(day) DESC, SUM(logins) DESC, protocol, program, version`,
		account, from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	var list []AccountClient
	err = scanAll(rows, func() error {
		var c AccountClient
		var first, last string
		if err := rows.Scan(&c.Protocol, &c.Program, &c.Version, &c.OS, &c.OSVersion, &c.Security, &c.TLSVersion, &c.IPVersion, &first, &last, &c.Logins); err != nil {
			return err
		}
		var err error
		if c.First, err = time.Parse(time.DateOnly, first); err != nil {
			return err
		}
		if c.Last, err = time.Parse(time.DateOnly, last); err != nil {
			return err
		}
		list = append(list, c)
		return nil
	})
	return list, err
}
