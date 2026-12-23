// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"crypto/tls"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/spamhistory"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// history is what the spam history (package spamhistory) gets of a message, besides what the
// session has already.
type history struct {
	// arrived is when the message had come in.
	arrived time.Time
	// What its header says.
	author, name, subject, messageID string
	// role is where it goes, junk what went to Junk for which account, and scores how sure the
	// own filters were that it is spam.
	role         string
	junk, scores map[uint64]float64
	// refused are the recipients that were refused for a blocklist, or because they do not take
	// mail from the sender.
	refused []refusal
	// noted: the spam history has it.
	noted bool
}

// refusal is a recipient that was refused, and why.
type refusal struct{ to, reason string }

// about takes what the spam history shows of the header.
func (h *history) about(header message.Header) {
	if fields := header.All("From"); len(fields) > 0 {
		if list := message.ParseAddresses(fields[0].Value()); len(list) > 0 {
			h.author, h.name = list[0].Email, list[0].Name
		}
	}
	if fields := header.All("Subject"); len(fields) > 0 {
		h.subject = cleanSubject(message.DecodeWords(fields[0].Value()))
	}
	if ids := header.MessageIDs("Message-ID"); len(ids) > 0 {
		h.messageID = ids[0]
	}
}

// answerText gives the text of an answer, or of another error.
func answerText(err error) string {
	if answer := (*smtpserver.Answer)(nil); errors.As(err, &answer) {
		return answer.Text
	}
	return err.Error()
}

// noteHistory gives the spam history what became of the message: inbox (which becomes junk when
// it went to Junk for somebody), refused or deferred, with the answer of a refusal.
func (s *session) noteHistory(id string, result *mailauth.Result, size int64, outcome, answer string) {
	h := s.historyEntry(id, outcome)
	if h == nil {
		return
	}
	h.Size = size
	if result != nil {
		h.SPF, h.DKIM, h.DMARC, h.ARC = string(result.SPF.Result), dkimResults(result.DKIM), result.DMARC.Result, result.ARC.Result
	}
	h.Author, h.AuthorName, h.Subject, h.MessageID = s.history.author, s.history.name, s.history.subject, s.history.messageID
	h.Filter, h.Young, h.Forwarded = s.verdict, s.young, s.forwarded
	if !s.history.arrived.IsZero() {
		h.Duration = time.Since(s.history.arrived)
	}
	h.Reasons = slices.Clone(s.junk)
	if len(s.junkHere) > 0 {
		h.Reasons = append(h.Reasons, "own filter")
	}
	if s.allowed {
		h.Reasons = append(h.Reasons, "a recipient takes all mail from the author")
	}
	if s.trusted {
		h.Reasons = append(h.Reasons, "trusted network")
	}
	if s.refusedFor != "" {
		h.Reasons = append(h.Reasons, s.refusedFor)
	}
	if answer != "" {
		h.Reasons = append(h.Reasons, answer)
	}
	for _, r := range s.recipients {
		to := store.SpamHistoryTo{Address: r.address, Outcome: outcome}
		if outcome == "inbox" {
			to.Outcome, to.Score = s.outcomeOf(r)
			if to.Outcome == "junk" {
				h.Outcome = "junk"
			}
		}
		h.To = append(h.To, to)
	}
	s.addRefused(h)
	spamhistory.Note(*h)
}

// noteRefused gives the spam history the recipients that were refused before a message came.
func (s *session) noteRefused() {
	if h := s.historyEntry("", "refused"); h != nil {
		s.addRefused(h)
		spamhistory.Note(*h)
	}
}

// historyEntry starts what the spam history gets, or gives nil when it gets nothing.
func (s *session) historyEntry(id, outcome string) *store.SpamHistory {
	if !s.SpamHistory || s.history.noted {
		return nil
	}
	s.history.noted = true
	h := &store.SpamHistory{At: time.Now(), LogID: id, IP: s.ip.Unmap().String(), Helo: s.conn.Helo(), MailFrom: s.from, Outcome: outcome}
	// Rcpt waited for it.
	s.sender.looking.Wait()
	h.Host = s.sender.name
	if state := s.conn.TLS(); state != nil {
		h.TLS = tls.VersionName(state.Version)
	}
	return h
}

// addRefused adds the recipients that were refused, and why.
func (s *session) addRefused(h *store.SpamHistory) {
	for _, r := range s.history.refused {
		h.To = append(h.To, store.SpamHistoryTo{Address: r.to, Outcome: "refused"})
		if !slices.Contains(h.Reasons, r.reason) {
			h.Reasons = append(h.Reasons, r.reason)
		}
	}
}

// outcomeOf tells what became of a message that came in for a recipient: inbox, junk or
// forwarded, and the highest score of the own filters of its accounts.
func (s *session) outcomeOf(r recipient) (string, *float64) {
	var score *float64
	junk := false
	for _, account := range r.route.Accounts {
		if v, ok := s.history.scores[account]; ok && (score == nil || v > *score) {
			score = &v
		}
		if _, ok := s.history.junk[account]; ok || s.history.role == store.RoleJunk {
			junk = true
		}
	}
	switch {
	case junk:
		return "junk", score
	case len(r.route.Accounts) == 0 && len(r.route.Forwards) > 0:
		return "forwarded", nil
	}
	return "inbox", score
}

// cleanSubject is a subject on one line.
func cleanSubject(subject string) string {
	return strings.Join(strings.Fields(subject), " ")
}
