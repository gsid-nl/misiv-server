// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"context"
	"crypto/tls"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocked"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// The answers for what is spam.
var (
	errSpam        = smtpserver.Reply(550, 5, 7, 1, "The message is refused as spam")
	errSpamLater   = smtpserver.Reply(451, 4, 7, 1, "The message is not accepted now, try again later")
	errSpamForward = smtpserver.Reply(550, 5, 7, 1, "The message looks like spam, and this address sends its mail on to another server")
	// errBlockedSender is for a recipient that does not want mail from the sender.
	errBlockedSender = smtpserver.Reply(550, 5, 7, 1, "The recipient does not take mail from this sender")
)

// sender is what is found out about the server that connects, while it still says hello.
type sender struct {
	looking group.Group
	// listings are the blocklists that it is on.
	listings []blocklist.Listing
	// name is its name in DNS, or unknown when it has none that leads back to it.
	name string
}

// look starts to find that out.
func (s *session) look() {
	if s.Listed != nil {
		s.sender.looking.Go(func() { s.sender.listings = s.Listed(s.ctx, s.ip) })
	}
	if s.Filter != nil || s.SpamHistory && s.DNS != nil {
		s.sender.looking.Go(func() { s.sender.name = nameOf(s.ctx, s.DNS, s.ip) })
	}
}

// nameTimeout is for the name of the server, which is for the other filter and the spam history.
const nameTimeout = 5 * time.Second

func nameOf(ctx context.Context, dns mailauth.Resolver, ip netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	names, _ := dns.LookupAddr(ctx, ip.String())
	// Anybody can give their addresses the name of somebody else.
	for _, name := range names[:min(len(names), 5)] {
		addresses, _ := dns.LookupNetIP(ctx, "ip", name)
		if slices.ContainsFunc(addresses, func(a netip.Addr) bool { return a.Unmap() == ip }) {
			return strings.TrimSuffix(name, ".")
		}
	}
	return "unknown"
}

// blocked gives the answer for a server that is on a list of which the mail is refused, for a
// recipient.
func (s *session) blocked(to string) error {
	s.sender.looking.Wait()
	for _, l := range s.sender.listings {
		if l.Refuse {
			text := fmt.Sprintf("%s is on the blocklist %s", s.ip, l.List)
			if l.Reason != "" {
				text += ": " + l.Reason
			}
			s.noteBlocked("refused blocklist "+l.List, stats.DomainOf(to))
			return smtpserver.Reply(550, 5, 7, 1, text)
		}
	}
	return nil
}

// noteBlocked notes mail that is refused or goes to Junk as spam (package blocked), once per
// message for each reason and domain.
func (s *session) noteBlocked(reason string, domains ...string) {
	var fresh []string
	for _, d := range domains {
		k := reason + " " + strings.ToLower(d)
		if s.noted == nil {
			s.noted = map[string]bool{}
		}
		if !s.noted[k] {
			s.noted[k] = true
			fresh = append(fresh, d)
		}
	}
	if len(fresh) > 0 {
		blocked.Note(s.ip, s.from, reason, fresh...)
	}
}

// junkReason gives the reason of a message in Junk for package blocked: dmarc, blocklist and the
// list, filter or attachment.
func junkReason(why string) string {
	kind, rest, _ := strings.Cut(why, " ")
	switch kind {
	case "blocklist":
		list, _, _ := strings.Cut(rest, " ")
		return "blocklist " + list
	case "new":
		return "new domain"
	}
	return strings.ToLower(kind)
}

// judge finds out whether a message is spam for everybody, and says why in s.junk. Or it gives
// the answer that refuses it.
func (s *session) judge(ctx context.Context, id string, incoming *blob.Spool, result mailauth.Result, author string) error {
	if result.DMARC.Action == mailauth.Quarantine {
		s.junk = append(s.junk, "DMARC")
	}
	s.sender.looking.Wait()
	for _, l := range s.sender.listings {
		s.junk = append(s.junk, "blocklist "+l.List)
	}
	if err := s.judgeAge(ctx, author); err != nil {
		return err
	}
	// What is spam already does not become more so.
	if s.DomainsListed != nil && len(s.junk) == 0 {
		if err := s.judgeDomains(ctx, incoming); err != nil {
			return err
		}
	}
	if s.Filter == nil {
		return nil
	}
	m := filter.Message{
		ID: id, IP: s.ip, Name: s.sender.name, Helo: cleanHelo(s.conn.Helo()), From: s.from, Results: s.Hostname + "; " + result.Results(),
		Content: incoming.Reader(), Size: incoming.Size(),
	}
	for _, r := range s.recipients {
		m.To = append(m.To, r.address)
	}
	if state := s.conn.TLS(); state != nil {
		m.TLS = tls.VersionName(state.Version)
	}
	verdict, err := s.Filter.Check(ctx, m)
	if err != nil {
		// Mail has to come in, also when the filter is away.
		s.log.Warn("the spam filter gives no answer, so this message goes on without it", "id", id, "error", err)
		stats.Count(stats.InFilterFailed, statsDomains(s.recipients)...)
		return nil
	}
	stats.Count(stats.InScanned, statsDomains(s.recipients)...)
	s.verdict = verdict.Reason
	say := func(answer *smtpserver.Answer) error {
		if verdict.Answer == "" {
			return answer
		}
		said := *answer
		said.Text = verdict.Answer
		return &said
	}
	switch {
	case s.allowed && verdict.Action != filter.Accept:
		// A recipient takes everything from the author: the others get it in Junk.
		s.junk = append(s.junk, "filter")
	case verdict.Action == filter.Reject:
		s.spam = true
		return say(errSpam)
	case verdict.Action == filter.Defer:
		s.spam = true
		return say(errSpamLater)
	case verdict.Action == filter.Junk:
		s.junk = append(s.junk, "filter")
	}
	return nil
}

// judgeAge looks at when the domains of the sender and of the author were registered. One that is
// new makes the message spam; one that is young goes in s.young, so the own filter needs less.
func (s *session) judgeAge(ctx context.Context, author string) error {
	said, isNew, young, err := s.age(ctx, s.from, author)
	switch {
	case err != nil:
		return err
	case isNew:
		s.junk = append(s.junk, "new domain "+said)
		s.young = said
	case young:
		s.young = said
	}
	return nil
}

// age tells of the youngest of the domains of the sender and of the author whether it was
// registered a short while ago: new (NewDomain) or young (YoungDomain), with its name and age.
func (o *Options) age(ctx context.Context, from, author string) (said string, isNew, young bool, err error) {
	if o.Registered == nil || o.NewDomain <= 0 && o.YoungDomain <= 0 {
		return "", false, false, nil
	}
	var domains []string
	for _, name := range []string{from, author} {
		d := blocklist.Registered(name[strings.LastIndexByte(name, '@')+1:])
		if d == "" || slices.Contains(domains, d) {
			continue
		}
		// Mail from here, also through another server, is not new for anybody.
		if here, err := o.Store.HasDomain(ctx, d); err != nil {
			return "", false, false, err
		} else if !here {
			domains = append(domains, d)
		}
	}
	registered := make([]time.Time, len(domains))
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Go(func() { registered[i] = o.Registered(ctx, d) })
	}
	wg.Wait()
	now := time.Now()
	youngest, at := "", time.Time{}
	for i, r := range registered {
		if !r.IsZero() && r.After(at) {
			youngest, at = domains[i], r
		}
	}
	if youngest == "" {
		return "", false, false, nil
	}
	age := now.Sub(at)
	said = fmt.Sprintf("%s (%d days)", youngest, int(age.Hours()/24))
	isNew = o.NewDomain > 0 && age < o.NewDomain
	young = !isNew && o.YoungDomain > 0 && age < o.YoungDomain
	return said, isNew, young, nil
}

// judgeDomains looks for the domains of the sender and of the links on blocklists.
func (s *session) judgeDomains(ctx context.Context, incoming *blob.Spool) error {
	junk, err := s.listedDomains(ctx, s.from, incoming)
	s.junk = append(s.junk, junk...)
	return err
}

// listedDomains gives why a message is spam for the domains of the sender (from, From and
// Reply-To) and of its links that are on blocklists, which are not of this server.
func (o *Options) listedDomains(ctx context.Context, from string, incoming *blob.Spool) ([]string, error) {
	parsed, err := message.Parse(incoming.Reader())
	if err != nil {
		return nil, err
	}
	names := []string{from}
	for _, a := range slices.Concat(parsed.From, parsed.ReplyTo) {
		names = append(names, a.Email)
	}
	for i, name := range names {
		names[i] = name[strings.LastIndexByte(name, '@')+1:]
	}
	links, err := parsed.Links(incoming.Reader())
	if err != nil {
		return nil, err
	}
	var junk []string
	for _, l := range o.DomainsListed(ctx, append(names, links...)) {
		// People here write to each other about it, and every answer to a message from here can have a
		// link to it.
		if here, err := o.Store.HasDomain(ctx, l.Domain); err != nil {
			return nil, err
		} else if !here {
			junk = append(junk, "blocklist "+l.List+" has "+l.Domain)
		}
	}
	return junk, nil
}

// keepSpam takes the forwards out of the route of a message that is spam: the other server
// would blame this one for it. Whoever has a copy here finds it in Junk. For an address that
// only forwards it is refused, so the sender knows.
func (s *session) keepSpam(route *store.Route, allowed []uint64) error {
	if len(s.junk) == 0 || len(route.Forwards) == 0 {
		return nil
	}
	// An account that takes everything from the author forwards it too.
	route.Forwards = slices.DeleteFunc(route.Forwards, func(f store.Forward) bool {
		return f.Account != 0 && !slices.Contains(allowed, f.Account)
	})
	if slices.ContainsFunc(route.Forwards, func(f store.Forward) bool { return f.Account == 0 }) {
		return errSpamForward
	}
	return nil
}

// junkFor names the recipients whose own filter took the message for spam, for the log.
func (s *session) junkFor(junk map[uint64]float64) []string {
	for _, account := range slices.Sorted(maps.Keys(junk)) {
		stats.Count(stats.InOwnSpam, stats.DomainOf(s.recipientOf(account)))
	}
	return s.scored(junk)
}

// scored gives the scores of accounts as the recipients they are, for the log.
func (s *session) scored(scores map[uint64]float64) []string {
	var list []string
	for _, account := range slices.Sorted(maps.Keys(scores)) {
		list = append(list, fmt.Sprintf("%s (%.3f)", s.recipientOf(account), scores[account]))
	}
	return list
}

// recipientOf gives the address that brought the message to an account.
func (s *session) recipientOf(account uint64) string {
	for _, r := range s.recipients {
		if slices.Contains(r.route.Accounts, account) {
			return r.address
		}
	}
	return ""
}

// statsDomains gives the domains of the recipients, for the statistics.
func statsDomains(list []recipient) []string {
	domains := make([]string, len(list))
	for i, r := range list {
		domains[i] = stats.DomainOf(r.address)
	}
	return domains
}
