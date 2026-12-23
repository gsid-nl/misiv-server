// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// ScanRequest is a message to judge as smtp-in does, without taking it in: for the admin API.
type ScanRequest struct {
	// Content is the message; its lines can end in LF.
	Content []byte
	// IP is the server that sent it, Helo the name it gave and MailFrom the envelope sender. Without
	// IP, SPF and the blocklists of servers say nothing, and DMARC passes only with DKIM.
	IP             netip.Addr
	Helo, MailFrom string
	// To is a recipient here, for its own filter and its spam policy, or empty.
	To string
}

// ScanResult is what smtp-in would make of a message.
type ScanResult struct {
	// Outcome is inbox, junk, refused or deferred; Reasons say why, as in the spam history, and
	// Answer is what a refusal would say.
	Outcome string
	Reasons []string
	Answer  string
	Author  string
	Auth    mailauth.Result
	// Host is the name of the server in DNS, unknown when it has none that leads back to it, or
	// empty without IP. Servers are the blocklists that it is on.
	Host    string
	Servers []blocklist.Listing
	// Young is the domain of the sender or the author with its age, when it was registered a short
	// while ago.
	Young string
	// Filter is what the other spam filter said, or empty without one.
	Filter string
	// Shared is what the filter of everybody says.
	Shared store.FilterScore
	// Own is how sure the own filter of To is that it is spam, or nil when it did not look.
	Own *float64
}

// ErrNotHere is for a recipient of a scan that is not here.
var ErrNotHere = errors.New("the recipient is not an address here")

// Scan judges a message as smtp-in does, as far as that can be without the connection: viruses and
// attachments are not looked at.
func (o *Options) Scan(ctx context.Context, r ScanRequest) (ScanResult, error) {
	content := message.CRLF(r.Content)
	incoming := o.Spooler.Passing(int64(len(content)))
	defer incoming.Close()
	if _, err := incoming.Write(content); err != nil {
		return ScanResult{}, err
	}
	var res ScanResult
	refuse := func(answer string, reason string) {
		if res.Outcome != "refused" {
			res.Outcome, res.Answer = "refused", answer
		}
		res.Reasons = append(res.Reasons, reason)
	}
	res.Outcome = "inbox"

	header, bodyStart, err := message.ReadHeader(incoming.Reader())
	if err != nil {
		return ScanResult{}, fmt.Errorf("%w: %w", store.ErrInvalid, err)
	}
	author, err := header.Author()
	if err != nil {
		refuse(smtpserver.ErrAuthor.Text, smtpserver.ErrAuthor.Text)
	}
	res.Author = author

	var route store.Route
	var to address.Address
	if r.To != "" {
		if to, err = address.Parse(r.To); err != nil {
			return ScanResult{}, ErrNotHere
		}
		if route, err = o.Store.Route(ctx, to, incoming.Size(), r.MailFrom == ""); err != nil {
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNoDomain) {
				return ScanResult{}, ErrNotHere
			}
			return ScanResult{}, err
		}
		if sender, err := address.ParseRemote(r.MailFrom); err == nil && route.Block(sender) {
			refuse(errBlockedSender.Text, "policy: the recipient does not take mail from the sender")
		}
	}

	var junk []string
	m := mailauth.Message{Author: author, Header: header, Content: incoming.Reader(), BodyStart: bodyStart}
	if r.IP.IsValid() {
		m.IP, m.Helo, m.MailFrom = r.IP.Unmap(), r.Helo, r.MailFrom
		var looking sync.WaitGroup
		if o.DNS != nil {
			looking.Go(func() { res.Host = nameOf(ctx, o.DNS, m.IP) })
		}
		if o.Listed != nil {
			res.Servers = o.Listed(ctx, m.IP)
		}
		looking.Wait()
	}
	for _, l := range res.Servers {
		if l.Refuse {
			text := fmt.Sprintf("%s is on the blocklist %s", m.IP, l.List)
			if l.Reason != "" {
				text += ": " + l.Reason
			}
			refuse(text, text)
		} else {
			junk = append(junk, "blocklist "+l.List)
		}
	}
	if res.Auth, err = o.Checker.Check(ctx, m); err != nil {
		return ScanResult{}, err
	}
	switch res.Auth.DMARC.Action {
	case mailauth.Reject:
		refuse(errDMARC.Text, "DMARC")
	case mailauth.Defer:
		if res.Outcome == "inbox" {
			res.Outcome, res.Answer = "deferred", errDMARCLater.Text
		}
	case mailauth.Quarantine:
		junk = append([]string{"DMARC"}, junk...)
	}

	said, isNew, young, err := o.age(ctx, r.MailFrom, author)
	if err != nil {
		return ScanResult{}, err
	}
	if isNew {
		junk = append(junk, "new domain "+said)
	}
	if isNew || young {
		res.Young = said
	}
	if o.DomainsListed != nil && len(junk) == 0 {
		listed, err := o.listedDomains(ctx, r.MailFrom, incoming)
		if err != nil {
			return ScanResult{}, err
		}
		junk = append(junk, listed...)
	}

	if res.Auth.FromAuthor() {
		route.Author, _ = address.ParseRemote(author)
	}
	allowed := len(route.Allowed()) > 0
	if o.Filter != nil {
		f := filter.Message{ID: "scan", IP: m.IP, Name: cmp.Or(res.Host, "unknown"), Helo: m.Helo, From: m.MailFrom, Results: o.Hostname + "; " + res.Auth.Results(),
			Content: incoming.Reader(), Size: incoming.Size()}
		if r.To != "" {
			f.To = []string{to.String()}
		}
		verdict, err := o.Filter.Check(ctx, f)
		switch {
		case err != nil:
			res.Filter = "no answer: " + err.Error()
		case allowed:
			res.Filter = verdict.Reason
		case verdict.Action == filter.Reject:
			res.Filter = verdict.Reason
			refuse(errSpam.Text, "filter")
		case verdict.Action == filter.Defer:
			res.Filter = verdict.Reason
			if res.Outcome == "inbox" {
				res.Outcome, res.Answer = "deferred", errSpamLater.Text
			}
		case verdict.Action == filter.Junk:
			res.Filter = verdict.Reason
			junk = append(junk, "filter")
		default:
			res.Filter = verdict.Reason
		}
	}

	route.Young = res.Young != "" && len(junk) == 0
	if res.Shared, err = o.Store.SharedScore(ctx, incoming, route.Young); err != nil {
		return ScanResult{}, err
	}
	ownJunk := false
	if len(route.Accounts) > 0 {
		judged, scores, err := o.Store.Judge(ctx, route, store.RoleInbox, incoming)
		if err != nil {
			return ScanResult{}, err
		}
		for _, account := range route.Accounts {
			if score, ok := scores[account]; ok && (res.Own == nil || score > *res.Own) {
				res.Own = &score
			}
			if _, ok := judged[account]; ok {
				ownJunk = true
			}
		}
	}

	res.Reasons = append(junk, res.Reasons...)
	if ownJunk {
		res.Reasons = append(res.Reasons, "own filter")
	}
	if allowed {
		res.Reasons = append(res.Reasons, "a recipient takes all mail from the author")
	}
	if res.Outcome == "inbox" && (ownJunk || len(junk) > 0 && !allowed) {
		res.Outcome = "junk"
	}
	if res.Reasons == nil {
		res.Reasons = []string{}
	}
	return res, nil
}
