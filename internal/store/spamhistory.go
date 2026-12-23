// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// SpamHistory is what smtp-in judged of one message that came in, or of a server that it refused
// for a blocklist before a message came (see package spamhistory).
type SpamHistory struct {
	ID uint64
	At time.Time
	// LogID is the id of the message in the log, or empty when it was refused before it came.
	LogID string
	// IP is the address of the server that brought it, Helo the name that it gave, Host its
	// name in DNS (unknown without one, empty when it was not asked) and TLS the version of the
	// encryption, such as TLS 1.3, or empty.
	IP, Helo, Host, TLS string
	// MailFrom is the envelope sender, empty for a bounce.
	MailFrom string
	// Author and AuthorName are the address and the name in From.
	Author, AuthorName string
	Subject, MessageID string
	Size               int64
	// What SPF, DKIM (domain=result), DMARC and ARC said.
	SPF        string
	DKIM       []string
	DMARC, ARC string
	// Outcome is inbox, junk (for one recipient or more), refused or deferred.
	Outcome string
	// Reasons say why, such as blocklist zen.spamhaus.org, DMARC, filter, new domain, own filter or
	// the answer of a refusal.
	Reasons []string
	// Filter is what the other spam filter said, and Young the domain of the sender with its age
	// when it was registered a short while ago.
	Filter, Young string
	// Forwarded says which address sent it on to where.
	Forwarded []string
	// Duration is how long it took from the end of the message to the answer.
	Duration time.Duration
	To       []SpamHistoryTo
}

// SpamHistoryTo is what became of a message in the spam history for one recipient.
type SpamHistoryTo struct {
	Address string
	// Outcome is inbox, junk, forwarded, refused or deferred.
	Outcome string
	// Score is how sure the own filter of the recipient was that it is spam, or nil without one.
	Score *float64
}

// The lengths of the columns of spam_history, in characters.
const (
	historyName    = 255
	historyAddress = 320
	historyDomain  = 253
	historyShort   = 16
	historyDKIM    = 1000
	historyText    = 10000
)

// clip makes text fit in a column of n characters, as valid UTF-8 without NUL.
func clip(text string, n int) string {
	text = strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), "\x00", "")
	if utf8.RuneCountInString(text) <= n {
		return text
	}
	i := 0
	for range n {
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
	}
	return text[:i]
}

// lines joins a list one per line, as it is kept.
func lines(list []string, n int) string {
	return clip(strings.Join(list, "\n"), n)
}

// unlines splits what lines joined.
func unlines(text string) []string {
	if text == "" {
		return []string{}
	}
	return strings.Split(text, "\n")
}

// historyDomainOf gives the domain of an address in lower case, or "".
func historyDomainOf(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	return clip(strings.ToLower(strings.TrimSuffix(address[at+1:], ".")), historyDomain)
}

// AddSpamHistory writes what smtp-in judged of messages.
func (s *Store) AddSpamHistory(ctx context.Context, list []SpamHistory) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		for _, h := range list {
			id, err := s.insert(ctx, tx, "INSERT INTO spam_history (at, log_id, ip, helo, host, tls, mail_from, from_domain, author, author_name, subject, message_id, "+
				"size, spf, dkim, dmarc, arc, outcome, reasons, filter, young, forwarded, milliseconds) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				h.At.UTC(), clip(h.LogID, historyShort), clip(h.IP, 45), clip(h.Helo, historyName), clip(h.Host, historyName), clip(h.TLS, historyShort),
				clip(h.MailFrom, historyAddress), historyDomainOf(h.MailFrom), clip(h.Author, historyAddress), clip(h.AuthorName, historyName),
				clip(h.Subject, historyName), clip(h.MessageID, historyName), h.Size, clip(h.SPF, historyShort), lines(h.DKIM, historyDKIM),
				clip(h.DMARC, historyShort), clip(h.ARC, historyShort), clip(h.Outcome, historyShort), lines(h.Reasons, historyText),
				clip(h.Filter, historyName), clip(h.Young, historyName), lines(h.Forwarded, historyText), min(h.Duration.Milliseconds(), 1<<31-1))
			if err != nil {
				return err
			}
			if len(h.To) == 0 {
				continue
			}
			args := make([]any, 0, 5*len(h.To))
			seen := map[string]bool{}
			for _, t := range h.To {
				address := clip(t.Address, historyAddress)
				if seen[address] {
					continue
				}
				seen[address] = true
				score := sql.NullFloat64{}
				if t.Score != nil {
					score = sql.NullFloat64{Float64: *t.Score, Valid: true}
				}
				args = append(args, id, address, historyDomainOf(address), clip(t.Outcome, historyShort), score)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO spam_history_to (history_id, address, domain, outcome, score) VALUES "+
				marks(len(args)/5, "(?, ?, ?, ?, ?)"), args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// SpamHistoryFilter is what of the spam history to give: what was not empty only that to a domain
// here, from a server (IP), from a sender domain, with an outcome, or with Search in the subject,
// the sender, the author or the Message-ID. Before is an id, to go on from the last of a page.
type SpamHistoryFilter struct {
	Domain, IP, Sender, Outcome, Search string
	Before                              uint64
	// Since and Until, when they are not zero, are the time: from Since, and before Until.
	Since, Until time.Time
}

// where gives the condition of the filter, without the outcome when that is not wanted.
func (f SpamHistoryFilter) where(s *Store, outcome bool) (string, []any) {
	var where []string
	var args []any
	if f.Domain != "" {
		where, args = append(where, "h.id IN (SELECT history_id FROM spam_history_to WHERE domain = ?)"), append(args, f.Domain)
	}
	for _, c := range []struct{ column, value string }{{"h.ip", f.IP}, {"h.from_domain", f.Sender}} {
		if c.value != "" {
			where, args = append(where, c.column+" = ?"), append(args, c.value)
		}
	}
	if outcome && f.Outcome != "" {
		where, args = append(where, "h.outcome = ?"), append(args, f.Outcome)
	}
	if f.Search != "" {
		pattern := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(f.Search)) + "%"
		var or []string
		for _, column := range []string{"h.subject", "h.mail_from", "h.author", "h.author_name", "h.message_id"} {
			or, args = append(or, s.dialect.Lower(column)+" LIKE ?"), append(args, pattern)
		}
		where = append(where, "("+strings.Join(or, " OR ")+")")
	}
	if f.Before != 0 {
		where, args = append(where, "h.id < ?"), append(args, f.Before)
	}
	if !f.Since.IsZero() {
		where, args = append(where, "h.at >= ?"), append(args, f.Since.UTC())
	}
	if !f.Until.IsZero() {
		where, args = append(where, "h.at < ?"), append(args, f.Until.UTC())
	}
	if len(where) == 0 {
		return "TRUE", args
	}
	return strings.Join(where, " AND "), args
}

// SpamHistoryList gives the spam history of the filter, the newest first, at most limit.
func (s *Store) SpamHistoryList(ctx context.Context, f SpamHistoryFilter, limit int) ([]SpamHistory, error) {
	where, args := f.where(s, true)
	return s.spamHistory(ctx, where, args, fmt.Sprintf(" ORDER BY h.id DESC LIMIT %d", max(limit, 1)))
}

// SpamHistoryEntry gives one message of the spam history, or ErrNotFound.
func (s *Store) SpamHistoryEntry(ctx context.Context, id uint64) (SpamHistory, error) {
	list, err := s.spamHistory(ctx, "h.id = ?", []any{id}, "")
	if err != nil {
		return SpamHistory{}, err
	}
	if len(list) == 0 {
		return SpamHistory{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) spamHistory(ctx context.Context, where string, args []any, rest string) ([]SpamHistory, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT h.id, h.at, h.log_id, h.ip, h.helo, h.host, h.tls, h.mail_from, h.author, h.author_name, h.subject, h.message_id, "+
		"h.size, h.spf, h.dkim, h.dmarc, h.arc, h.outcome, h.reasons, h.filter, h.young, h.forwarded, h.milliseconds FROM spam_history h WHERE "+where+rest, args...)
	if err != nil {
		return nil, err
	}
	var list []SpamHistory
	index := map[uint64]int{}
	err = scanAll(rows, func() error {
		var h SpamHistory
		var dkim, reasons, forwarded string
		var ms int64
		if err := rows.Scan(&h.ID, &h.At, &h.LogID, &h.IP, &h.Helo, &h.Host, &h.TLS, &h.MailFrom, &h.Author, &h.AuthorName, &h.Subject, &h.MessageID,
			&h.Size, &h.SPF, &dkim, &h.DMARC, &h.ARC, &h.Outcome, &reasons, &h.Filter, &h.Young, &forwarded, &ms); err != nil {
			return err
		}
		h.DKIM, h.Reasons, h.Forwarded, h.Duration = unlines(dkim), unlines(reasons), unlines(forwarded), time.Duration(ms)*time.Millisecond
		h.To = []SpamHistoryTo{}
		index[h.ID] = len(list)
		list = append(list, h)
		return nil
	})
	if err != nil || len(list) == 0 {
		return list, err
	}
	ids := make([]any, len(list))
	for i, h := range list {
		ids[i] = h.ID
	}
	rows, err = s.db.QueryContext(ctx, "SELECT history_id, address, outcome, score FROM spam_history_to WHERE history_id IN ("+marks(len(ids), "?")+") ORDER BY history_id, address", ids...)
	if err != nil {
		return nil, err
	}
	err = scanAll(rows, func() error {
		var id uint64
		var t SpamHistoryTo
		var score sql.NullFloat64
		if err := rows.Scan(&id, &t.Address, &t.Outcome, &score); err != nil {
			return err
		}
		if score.Valid {
			t.Score = &score.Float64
		}
		if i, ok := index[id]; ok {
			list[i].To = append(list[i].To, t)
		}
		return nil
	})
	return list, err
}

// SpamHistoryCounts counts the messages of the filter per outcome, whatever the outcome of the
// filter is.
func (s *Store) SpamHistoryCounts(ctx context.Context, f SpamHistoryFilter) (map[string]int64, error) {
	f.Before = 0
	where, args := f.where(s, false)
	rows, err := s.db.QueryContext(ctx, "SELECT h.outcome, COUNT(*) FROM spam_history h WHERE "+where+" GROUP BY h.outcome", args...)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	err = scanAll(rows, func() error {
		var outcome string
		var n int64
		if err := rows.Scan(&outcome, &n); err != nil {
			return err
		}
		counts[outcome] = n
		return nil
	})
	return counts, err
}

// RemoveOldSpamHistory removes the spam history from before keep ago: all of it when keep is 0.
func (s *Store) RemoveOldSpamHistory(ctx context.Context, keep time.Duration) error {
	until := s.now().Add(-keep).UTC()
	query := s.dialect.DeleteSome("spam_history", "at < ?", "1000")
	for {
		result, err := s.exec(ctx, query, until)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n < 1000 {
			return err
		}
	}
}

// SpamHistoryMinute is how many messages of the spam history had an outcome in a minute.
type SpamHistoryMinute struct {
	Minute  time.Time
	Outcome string
	Count   int64
}

// SpamHistoryMinutes counts the messages of the filter per minute and outcome, from from up to to,
// whatever the outcome of the filter is. Minutes without any are not in it.
func (s *Store) SpamHistoryMinutes(ctx context.Context, f SpamHistoryFilter, from, to time.Time) ([]SpamHistoryMinute, error) {
	f.Before = 0
	where, args := f.where(s, false)
	rows, err := s.db.QueryContext(ctx, "SELECT CAST(h.at AS CHAR(16)), h.outcome, COUNT(*) FROM spam_history h WHERE "+where+
		" AND h.at >= ? AND h.at < ? GROUP BY 1, 2", append(args, from.UTC(), to.UTC())...)
	if err != nil {
		return nil, err
	}
	var list []SpamHistoryMinute
	err = scanAll(rows, func() error {
		var m SpamHistoryMinute
		var minute string
		if err := rows.Scan(&minute, &m.Outcome, &m.Count); err != nil {
			return err
		}
		if m.Minute, err = time.Parse("2006-01-02 15:04", minute); err != nil {
			return fmt.Errorf("a minute of the spam history: %w", err)
		}
		list = append(list, m)
		return nil
	})
	return list, err
}

// SpamHistoryTop is a server, a sender domain or a domain here with many messages in the spam
// history.
type SpamHistoryTop struct {
	Value string
	// Host is the name of a server in DNS, as it was last.
	Host   string
	Total  int64
	Counts map[string]int64
}

// SpamHistoryTops gives those with the most messages of the filter, whatever its outcome, at most
// limit: by ip (the server), sender (the domain of the envelope sender) or domain (of the
// recipients, each counted with its own outcome).
func (s *Store) SpamHistoryTops(ctx context.Context, f SpamHistoryFilter, by string, limit int) ([]SpamHistoryTop, error) {
	f.Before, f.Outcome = 0, ""
	from, column, outcome := "spam_history h", "", "h.outcome"
	switch by {
	case "ip":
		column = "h.ip"
	case "sender":
		column = "h.from_domain"
	case "domain":
		from, column, outcome = "spam_history_to t JOIN spam_history h ON h.id = t.history_id", "t.domain", "t.outcome"
	default:
		return nil, fmt.Errorf("the spam history has no top by %q", by)
	}
	where, args := f.where(s, false)
	host := ""
	if by == "ip" {
		host = ", MAX(h.host)"
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("SELECT %s, COUNT(*)%s FROM %s WHERE %s GROUP BY %s ORDER BY COUNT(*) DESC, %s LIMIT %d",
		column, host, from, where, column, column, max(limit, 1)), args...)
	if err != nil {
		return nil, err
	}
	var list []SpamHistoryTop
	index := map[string]int{}
	err = scanAll(rows, func() error {
		t := SpamHistoryTop{Counts: map[string]int64{}}
		dest := []any{&t.Value, &t.Total}
		if host != "" {
			dest = append(dest, &t.Host)
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		index[t.Value] = len(list)
		list = append(list, t)
		return nil
	})
	if err != nil || len(list) == 0 {
		return list, err
	}
	values := make([]any, len(list))
	for i, t := range list {
		values[i] = t.Value
	}
	rows, err = s.db.QueryContext(ctx, fmt.Sprintf("SELECT %s, %s, COUNT(*) FROM %s WHERE %s AND %s IN (%s) GROUP BY 1, 2",
		column, outcome, from, where, column, marks(len(values), "?")), append(args, values...)...)
	if err != nil {
		return nil, err
	}
	err = scanAll(rows, func() error {
		var value, o string
		var n int64
		if err := rows.Scan(&value, &o, &n); err != nil {
			return err
		}
		if i, ok := index[value]; ok {
			list[i].Counts[o] = n
		}
		return nil
	})
	return list, err
}
