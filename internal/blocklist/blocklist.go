// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package blocklist asks blocklists in DNS about the address of a server, and about the domains in a
// message (RFC 5782).
package blocklist

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/group"
)

// timeout is for all lists together. Mail does not wait for a list that does not answer.
const timeout = 5 * time.Second

// Resolver is what is asked of DNS; *net.Resolver has it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Listing is a list with the address or the domain on it.
type Listing struct {
	List string
	// Domain is the domain that is on it, or empty for an address.
	Domain string
	// Reason is what the list says about it, often a page to visit. It can be empty.
	Reason string
	// Refuse: mail from it is refused. Otherwise it is spam.
	Refuse bool
}

// Lists are the names of the lists to ask.
type Lists struct {
	// Mail from a server on one of Refuse is refused, and from one on one of Junk it is spam.
	Refuse, Junk []string
	// Mail with a domain in it that is on one of Domains is spam.
	Domains []string
}

// Checker asks the lists.
type Checker struct {
	dns   Resolver
	lists Lists
	log   *slog.Logger
}

// New makes a checker.
func New(dns Resolver, lists Lists, log *slog.Logger) *Checker {
	return &Checker{dns: dns, lists: lists, log: log}
}

// Look gives the lists that an address is on. One that does not answer does not count.
func (c *Checker) Look(ctx context.Context, ip netip.Addr) []Listing {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil
	}
	var questions []question
	for i, list := range slices.Concat(c.lists.Refuse, c.lists.Junk) {
		questions = append(questions, question{reversed(ip), Listing{List: list, Refuse: i < len(c.lists.Refuse)}})
	}
	return c.askAll(ctx, questions)
}

// maxDomains is how many domains of one message are looked up.
const maxDomains = 30

// LookDomains gives the lists that the domains of some names are on: the names of the servers in
// links, and those in addresses. The lists know the name that somebody can register, and not
// those below it, so only that is asked: for www.example.co.uk it is example.co.uk.
func (c *Checker) LookDomains(ctx context.Context, names []string) []Listing {
	var questions []question
	var asked []string
	for _, name := range names {
		domain := registered(name)
		if domain == "" || slices.Contains(asked, domain) {
			continue
		}
		if asked = append(asked, domain); len(asked) > maxDomains {
			break
		}
		for _, list := range c.lists.Domains {
			questions = append(questions, question{domain + ".", Listing{List: list, Domain: domain}})
		}
	}
	return c.askAll(ctx, questions)
}

// lenient also takes names that no server can have, such as a_b.example.com: DNS does, so they are
// in links.
var lenient = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// registered gives the part of a name that somebody registered, or nothing when there is none.
func registered(name string) string {
	name, err := lenient.ToASCII(strings.Trim(name, "."))
	if err != nil {
		return ""
	}
	// An IP address has no such part, and that is right: these lists are not for addresses.
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return ""
	}
	// What it was made of can still be wrong.
	if domain, err = address.Domain(domain); err != nil {
		return ""
	}
	return domain
}

// question is what to ask a list: what goes before the name of the list, and the listing it
// becomes.
type question struct {
	name string
	Listing
}

// askAll asks at the same time, and gives those with an answer.
func (c *Checker) askAll(ctx context.Context, questions []question) []Listing {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	listed := make([]bool, len(questions))
	var wait group.Group
	for i := range questions {
		wait.Go(func() {
			q := &questions[i]
			q.Reason, listed[i] = c.ask(ctx, *q)
		})
	}
	wait.Wait()
	var listings []Listing
	for i, q := range questions {
		if listed[i] {
			listings = append(listings, q.Listing)
		}
	}
	return listings
}

func (c *Checker) ask(ctx context.Context, q question) (reason string, listed bool) {
	name, list := q.name+q.List, q.List
	answers, err := c.dns.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		if failed := (*net.DNSError)(nil); !errors.As(err, &failed) || !failed.IsNotFound {
			c.log.Warn("a blocklist does not answer", "list", list, "error", err)
		}
		return "", false
	}
	for _, a := range answers {
		b := a.Unmap().As4()
		switch {
		case b[0] != 127 || b == [4]byte{127, 0, 0, 1}:
			// Not an answer of a list: somebody else has its name now, or answers for every name.
		case b[1] == 255 && b[2] == 255:
			// Spamhaus says so that it was asked in a way that it does not allow.
			c.log.Warn("a blocklist refuses to answer: it wants its users to have a DNS resolver of their own, or an account", "list", list, "answer", a.String())
			return "", false
		case q.Domain != "" && b[2] == 1 && b[3] >= 100:
			// So Spamhaus marks a domain of somebody honest, of which others abuse the site or the links.
			// That is not enough to put every message with the domain in it with the spam.
		default:
			listed = true
		}
	}
	if !listed {
		return "", false
	}
	// It is only for people, so without it the answer is as good.
	if texts, err := c.dns.LookupTXT(ctx, name); err == nil && len(texts) > 0 {
		reason = printable(texts[0])
	}
	return reason, true
}

// reversed gives the parts of an address from back to front, each with a dot after it.
func reversed(ip netip.Addr) string {
	var b strings.Builder
	if ip.Is4() {
		parts := ip.As4()
		for i := len(parts) - 1; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(parts[i])) + ".")
		}
		return b.String()
	}
	parts := ip.As16()
	for i := len(parts) - 1; i >= 0; i-- {
		const digits = "0123456789abcdef"
		b.Write([]byte{digits[parts[i]&15], '.', digits[parts[i]>>4], '.'})
	}
	return b.String()
}

// printable makes a text fit for an answer to the sender.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), 200)]
}
