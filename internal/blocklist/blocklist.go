// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package blocklist asks blocklists in DNS about the address of a server (RFC 5782).
package blocklist

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// timeout is for all lists together. Mail does not wait for a list that does not answer.
const timeout = 5 * time.Second

// Resolver is what is asked of DNS; *net.Resolver has it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Listing is a list with the address on it.
type Listing struct {
	List string
	// Reason is what the list says about it, often a page to visit. It can be empty.
	Reason string
	// Refuse: mail from it is refused. Otherwise it is spam.
	Refuse bool
}

// Checker asks the lists.
type Checker struct {
	dns          Resolver
	refuse, junk []string
	log          *slog.Logger
}

// New makes a checker for two kinds of lists: mail from a server on one of the first is
// refused, and from one on the others is spam.
func New(dns Resolver, refuse, junk []string, log *slog.Logger) *Checker {
	return &Checker{dns: dns, refuse: refuse, junk: junk, log: log}
}

// Look gives the lists that an address is on. One that does not answer does not count.
func (c *Checker) Look(ctx context.Context, ip netip.Addr) []Listing {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	found := make([]*Listing, len(c.refuse)+len(c.junk))
	var wait group.Group
	for i := range found {
		wait.Go(func() {
			list, refuse := "", i < len(c.refuse)
			if refuse {
				list = c.refuse[i]
			} else {
				list = c.junk[i-len(c.refuse)]
			}
			if reason, listed := c.ask(ctx, ip, list); listed {
				found[i] = &Listing{List: list, Reason: reason, Refuse: refuse}
			}
		})
	}
	wait.Wait()
	var listings []Listing
	for _, l := range found {
		if l != nil {
			listings = append(listings, *l)
		}
	}
	return listings
}

func (c *Checker) ask(ctx context.Context, ip netip.Addr, list string) (reason string, listed bool) {
	name := reversed(ip) + list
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
