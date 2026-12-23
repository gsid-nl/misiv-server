// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package db

import "testing"

func TestRebind(t *testing.T) {
	for query, want := range map[string]string{
		"SELECT a FROM t WHERE b = ? AND c IN (?, ?)":   "SELECT a FROM t WHERE b = $1 AND c IN ($2, $3)",
		"SELECT '?', \"?\" FROM t WHERE a = ?":          "SELECT '?', \"?\" FROM t WHERE a = $1",
		"SELECT 'it''s ?' FROM t -- what?\nWHERE a = ?": "SELECT 'it''s ?' FROM t -- what?\nWHERE a = $1",
	} {
		if got := Rebind(query); got != want {
			t.Errorf("%q: got %q", query, got)
		}
	}
}

// The statements that differ come out as each database wants them.
func TestDialect(t *testing.T) {
	my, pg := Dialect{Name: "mysql"}, Dialect{Name: "postgres"}
	for _, c := range []struct{ got, want string }{
		{my.OnDuplicate("k", "n = t.n + VALUES(n)"), " ON DUPLICATE KEY UPDATE n = t.n + VALUES(n)"},
		{pg.OnDuplicate("k", "n = t.n + VALUES(n)"), " ON CONFLICT (k) DO UPDATE SET n = t.n + EXCLUDED.n"},
		{my.OnDuplicate("a, b", ""), " ON DUPLICATE KEY UPDATE a = a"},
		{pg.OnDuplicate("a, b", ""), " ON CONFLICT (a, b) DO NOTHING"},
		{my.OnDuplicateIf("k", "t", "at", "t.at <= ?"), " ON DUPLICATE KEY UPDATE at = IF(t.at <= ?, VALUES(at), t.at)"},
		{pg.OnDuplicateIf("k", "t", "at", "t.at <= ?"), " ON CONFLICT (k) DO UPDATE SET at = EXCLUDED.at WHERE t.at <= ?"},
		{pg.Ignore("INSERT IGNORE INTO t (a) VALUES (?)"), "INSERT INTO t (a) VALUES (?) ON CONFLICT DO NOTHING"},
		{my.Ignore("INSERT IGNORE INTO t (a) VALUES (?)"), "INSERT IGNORE INTO t (a) VALUES (?)"},
		{pg.DeleteSome("t", "a < ?", "100"), "DELETE FROM t WHERE ctid IN (SELECT ctid FROM t WHERE a < ? LIMIT 100)"},
		{my.UpdateJoin("r x", "d y", "y.id = x.d", "x.s = ?, x.t = y.t", "y.o = ?"), "UPDATE r x JOIN d y ON y.id = x.d SET x.s = ?, x.t = y.t WHERE y.o = ?"},
		{pg.UpdateJoin("r x", "d y", "y.id = x.d", "x.s = ?, x.t = y.t", "y.o = ?"), "UPDATE r x SET s = ?, t = y.t FROM d y WHERE y.id = x.d AND y.o = ?"},
		{pg.GroupConcat("r", "r", ",", true), "STRING_AGG(DISTINCT CAST(r AS TEXT), ',' ORDER BY CAST(r AS TEXT))"},
		{my.GroupConcat("i", "i", ",", false), "GROUP_CONCAT(i ORDER BY i SEPARATOR ',')"},
	} {
		if c.got != c.want {
			t.Errorf("got  %s\nwant %s", c.got, c.want)
		}
	}
}
