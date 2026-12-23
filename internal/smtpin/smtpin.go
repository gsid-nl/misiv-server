// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package smtpin is the role that receives mail from other servers, on port 25.
package smtpin

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/blocklist"
	"github.com/gsid-nl/misiv-server/internal/clamd"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/mailauth"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/rdap"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/smtpserver"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	maxRecipients = 100
	// maxRefused is how many recipients one connection may get wrong before it is closed:
	// more is somebody who tries names.
	maxRefused = 20
	// maxReceived is how many servers a message may have passed; more is a loop.
	maxReceived = 100
	// handleTimeout is for what comes after the content: the checks and the storing. The
	// sender waits for at least ten minutes.
	handleTimeout = 2 * time.Minute
)

// Options are what the role needs.
type Options struct {
	Hostname        string
	MaxMessageBytes int64
	// TLS is nil for a server without STARTTLS.
	TLS     *tls.Config
	Store   *store.Store
	Spooler *blob.Spooler
	// Folder is the queue folder, where every message goes before the sender hears that it is
	// safe.
	Folder  queuedir.Putter
	Checker *mailauth.Checker
	// Listed asks blocklists about the address of a server. It is nil without any.
	Listed func(context.Context, netip.Addr) []blocklist.Listing
	// DomainsListed asks blocklists about the domains in a message. It is nil without any.
	DomainsListed func(context.Context, []string) []blocklist.Listing
	// Registered gives when a domain was registered, zero when that is not known. Mail from a
	// domain younger than NewDomain is spam, and from one younger than YoungDomain the own filter
	// needs less for it (bayes.Young). It is nil, or they are 0, when that is not looked at.
	Registered             func(context.Context, string) time.Time
	NewDomain, YoungDomain time.Duration
	// Registries keeps what the registries said, also when the settings are read again.
	Registries *rdap.Client
	// Filter is another program that looks at every message, or nil. Then DNS is needed as well,
	// as it is for SpamHistory: both have the name of the server in DNS.
	Filter *filter.Client
	// Attachments is what happens to a message with an attachment that can harm a computer:
	// MalwareRefuse (also when it is empty), MalwareJunk or MalwareAccept.
	Attachments string
	// Clamd is ClamAV, which looks at every message for a virus, or nil.
	Clamd *clamd.Client
	DNS   mailauth.Resolver
	// Outbox takes what addresses here forward to other servers. It is nil on a server that
	// does not send mail.
	Outbox *outbox.Outbox
	// Sieve runs the Sieve scripts of the accounts; nil is never.
	Sieve *sievefilter.Filter
	Log   *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
	// Trusted are the networks that send as this machine does, such as monit on 127.0.0.1: their
	// mail is not refused for SPF, DKIM or DMARC, and not judged as spam.
	Trusted []netip.Prefix
	// SpamHistory: what is judged of every message goes to the spam history (package spamhistory).
	SpamHistory bool
	// Now, when it is set, gives the options for a connection that opens now, in place of these:
	// so they change when the settings are read again, and a connection keeps those it got.
	// Hostname, TLS, MaxMessageBytes and the numbers of connections stay as they are here.
	Now func() *Options
}

// Serve receives mail until the context is done.
func Serve(ctx context.Context, listener net.Listener, o Options) error {
	return smtpserver.Serve(ctx, listener, smtpserver.Options{
		Hostname: o.Hostname, MaxMessageBytes: o.MaxMessageBytes, MaxRecipients: maxRecipients, TLS: o.TLS, Log: o.Log,
		MaxConnections: o.MaxConnections, MaxConnectionsPerIP: o.MaxConnectionsPerIP,
	}, func(c *smtpserver.Conn) smtpserver.Session {
		now := &o
		if o.Now != nil {
			now = o.Now()
		}
		s := &session{
			Options: now, ctx: context.WithoutCancel(ctx), conn: c, ip: c.IP(), log: now.Log.With("ip", c.IP().String()),
			trusted: slices.ContainsFunc(now.Trusted, func(n netip.Prefix) bool { return n.Contains(c.IP().Unmap()) }),
		}
		if !s.trusted {
			s.look()
		}
		stats.Count(stats.InConnections)
		return s
	})
}
