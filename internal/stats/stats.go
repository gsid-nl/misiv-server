// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package stats counts what the server does: the mail that comes in, is sent, delivered, refused
// or bounced, what the spam filter says, and who logs in. Code counts with Count and Add; every
// minute Run writes what that minute brought to the database, where the numbers of every process
// and every server add up. They are kept per minute for all domains together, and per day for
// all of them and for each domain here (see store.AddStats).
//
// Only numbers and domains are counted: no address, person or text is in here.
package stats

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// What is counted. The domain of what comes in is that of the recipients; of what is sent, that
// of the account. A delivery into a mailbox here counts for the domain of the recipient, and a
// delivery to another server for that of the sender.
const (
	// InConnections are the connections of other servers on port 25.
	InConnections = "in.connections"
	// InMessages are the messages that came in, InRecipients the recipients of those and InBytes
	// their size. InEncrypted are the messages that came over TLS.
	InMessages   = "in.messages"
	InRecipients = "in.recipients"
	InBytes      = "in.bytes"
	InEncrypted  = "in.encrypted"
	// InRefused are the messages that were refused, and InDeferred those that the sender has to
	// try again later. Each also counts with the reason after it, such as in.refused.dmarc.
	InRefused  = "in.refused"
	InDeferred = "in.deferred"
	// InBrokeOff are the messages of which the connection broke off before the end.
	InBrokeOff = "in.broke_off"
	// InRecipientRefused are the recipients that were refused, also with the reason after it, such
	// as in.recipient_refused.unknown.
	InRecipientRefused = "in.recipient_refused"
	// InSpam are the messages that went to Junk for everybody, also with each reason after it
	// (in.spam.dmarc, in.spam.blocklist, in.spam.filter); InHam the others. InOwnSpam are the
	// recipients whose own filter took one of those for spam.
	InSpam    = "in.spam"
	InHam     = "in.ham"
	InOwnSpam = "in.own_spam"
	// InScanned are the messages that the other spam filter looked at, and InFilterFailed those
	// that came in without it, because it did not answer.
	InScanned      = "in.scanned"
	InFilterFailed = "in.filter_failed"
	// InVirusScanned are the messages that ClamAV looked at, and InVirusFailed those that came in
	// without it, because it did not answer or the message was too large.
	InVirusScanned = "in.virus_scanned"
	InVirusFailed  = "in.virus_failed"
	// InForwarded are the copies that went on to another server.
	InForwarded = "in.forwarded"
	// InSPF, InDKIM, InDMARC and InARC count the result of each message after it, such as
	// in.spf.pass or in.dmarc.fail.
	InSPF   = "in.spf"
	InDKIM  = "in.dkim"
	InDMARC = "in.dmarc"
	InARC   = "in.arc"

	// OutMessages are the messages that accounts sent, in any way, OutRecipients their recipients
	// and OutBytes their size; the domain is that in From. OutRefused are the messages and
	// recipients that the server did not take on port 465 or 587, with the reason after it.
	OutMessages   = "out.messages"
	OutRecipients = "out.recipients"
	OutBytes      = "out.bytes"
	OutRefused    = "out.refused"
	// OutVacation are the answers sent because somebody is away.
	OutVacation = "out.vacation"

	// DeliveredLocal are the recipients that got a message in their mailbox here, DeliveredRemote
	// those on another server, and DeliveredForwarded those to whom an address here sent it on.
	DeliveredLocal     = "delivery.local"
	DeliveredRemote    = "delivery.remote"
	DeliveredForwarded = "delivery.forwarded"
	// DeliveryEncrypted and DeliveryPlain tell how it went to the other server.
	DeliveryEncrypted = "delivery.encrypted"
	DeliveryPlain     = "delivery.plain"
	// DeliveryDeferred are the attempts for a recipient that have to be done again, DeliveryBounced
	// the recipients that will not get it, and DeliveryExpired those of them for whom the server
	// gave up after days. DeliveryReports are the reports that told a sender about it.
	DeliveryDeferred = "delivery.deferred"
	DeliveryBounced  = "delivery.bounced"
	DeliveryExpired  = "delivery.expired"
	DeliveryReports  = "delivery.reports"

	// Logins are the logins with a password that are right, per protocol after it (logins.imap,
	// logins.submission, logins.jmap, logins.managesieve); LoginsFailed those that are not, and LoginsBlocked those
	// of a network that tried too often.
	Logins        = "logins"
	LoginsFailed  = "logins.failed"
	LoginsBlocked = "logins.blocked"
	// QueueFailed are the messages that the role queue gave up on: they are in the folder
	// failed in the queue folder.
	QueueFailed = "queue.failed"
	// IMAPConnections are the connections of mail programs over IMAP, and
	// ManageSieveConnections those that change Sieve scripts.
	IMAPConnections        = "imap.connections"
	ManageSieveConnections = "managesieve.connections"

	// LearnedSpam and LearnedHam are the messages that people put in Junk or took out of it, from
	// which their own filter learns.
	LearnedSpam = "learned.spam"
	LearnedHam  = "learned.ham"
)

// maxCounted is how many numbers wait at most when the database is away: the rest is lost.
const maxCounted = 100_000

type key struct{ name, domain string }

var (
	mu      sync.Mutex
	counted = map[key]int64{}
)

// Count counts one of name: once for all domains together, and once for each of the domains.
// The same domain twice counts once, and one that is not here is left out when it is written.
func Count(name string, domains ...string) { Add(name, 1, domains...) }

// Add counts n of name, as Count does.
func Add(name string, n int64, domains ...string) {
	if n == 0 {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	counted[key{name, ""}] += n
	for i, d := range domains {
		if d != "" && !slices.ContainsFunc(domains[:i], func(e string) bool { return strings.EqualFold(d, e) }) {
			counted[key{name, strings.ToLower(d)}] += n
		}
	}
}

// Because counts name and name.reason, such as in.refused and in.refused.dmarc.
func Because(name, reason string, domains ...string) {
	Count(name, domains...)
	Count(name+"."+reason, domains...)
}

// DomainOf gives the domain of an address, or "" when it has none.
func DomainOf(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	return address[at+1:]
}

// Take gives what was counted since the last time, and starts again from nothing.
func Take() []store.Stat {
	mu.Lock()
	defer mu.Unlock()
	list := make([]store.Stat, 0, len(counted))
	for k, n := range counted {
		list = append(list, store.Stat{Name: k.name, Domain: k.domain, Count: n})
	}
	clear(counted)
	return list
}

// putBack counts again what could not be written.
func putBack(list []store.Stat) {
	mu.Lock()
	defer mu.Unlock()
	for _, st := range list {
		if k := (key{st.Name, st.Domain}); len(counted) < maxCounted || counted[k] != 0 {
			counted[k] += st.Count
		}
	}
}

// Store is where the numbers go.
type Store interface {
	AddStats(ctx context.Context, minute time.Time, list []store.Stat) error
}

// Run writes what was counted at the end of every minute, until ctx ends. Call Write once more
// when everything else has stopped.
func Run(ctx context.Context, s Store, log *slog.Logger) {
	for {
		now := time.Now()
		timer := time.NewTimer(now.Truncate(time.Minute).Add(time.Minute).Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		Write(ctx, s, log)
	}
}

// Write writes what was counted, for the minute that is just over. When that fails it is
// written the next time, so a moment without the database loses nothing.
func Write(ctx context.Context, s Store, log *slog.Logger) {
	list := Take()
	if len(list) == 0 {
		return
	}
	if err := s.AddStats(ctx, time.Now().Add(-time.Second), list); err != nil {
		log.Error("writing the statistics failed", "error", err)
		putBack(list)
	}
}
