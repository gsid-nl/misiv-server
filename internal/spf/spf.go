// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package spf checks whether a domain lets a server send mail for it (RFC 7208).
package spf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Resolver is what SPF asks DNS; *net.Resolver has it all. Names end in a dot, so nothing is
// put after them.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	// LookupNetIP gives the addresses of one kind, ip4 or ip6, or with ip of both.
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// The results, with the names of RFC 7208.
const (
	// None: the domain has no record, or there is no domain.
	None = "none"
	// Neutral: the domain says nothing about this server.
	Neutral = "neutral"
	Pass    = "pass"
	// Fail: the domain says that this server may not send its mail.
	Fail = "fail"
	// SoftFail: it probably may not.
	SoftFail = "softfail"
	// TempError: DNS does not answer.
	TempError = "temperror"
	// PermError: the record is wrong.
	PermError = "permerror"
)

// The limits of RFC 7208 (4.6.4), so that nobody can make this server ask DNS without end.
const (
	// maxLookups is for the terms that need DNS, of all records together.
	maxLookups = 10
	// maxVoid is for those that find nothing.
	maxVoid = 2
	// maxNames is for the servers of one MX or PTR lookup.
	maxNames = 10
)

// Check gives the result for a server that sends mail from the sender, with the name it gave
// itself. Without a sender, as for a bounce, it is about that name. The error says why the
// result is temperror or permerror.
func Check(ctx context.Context, dns Resolver, ip netip.Addr, helo, sender string) (string, error) {
	c := &check{ctx: ctx, dns: dns, ip: ip.Unmap(), helo: helo}
	c.family, c.bits = "ip4", 32
	if c.ip.Is6() {
		c.family, c.bits = "ip6", 128
	}
	at := strings.LastIndexByte(sender, '@')
	c.local, c.domain = sender[:max(at, 0)], sender[at+1:]
	if sender == "" {
		c.domain = helo
	}
	if c.local == "" {
		c.local = "postmaster"
	}
	return c.host(c.domain)
}

// check is one check with all records it leads to.
type check struct {
	ctx context.Context
	dns Resolver

	ip     netip.Addr
	family string
	bits   int
	// local and domain are the sender.
	local, domain, helo string

	lookups, void int
	// names are the names of the address, when known.
	names      []string
	namesKnown bool
}

// problem is an error that is the result.
type problem struct {
	result, text string
}

func (p *problem) Error() string { return p.text }

func wrong(format string, v ...any) error { return &problem{PermError, fmt.Sprintf(format, v...)} }

// host gives the result for the record of one domain.
func (c *check) host(domain string) (string, error) {
	domain = strings.TrimSuffix(domain, ".")
	if !validName(domain) || !strings.Contains(domain, ".") {
		return None, nil
	}
	result, err := c.evaluate(domain)
	var p *problem
	if errors.As(err, &p) {
		return p.result, err
	}
	return result, err
}

func (c *check) evaluate(domain string) (string, error) {
	text, err := c.record(domain)
	if text == "" || err != nil {
		return None, err
	}
	r, err := parse(text)
	if err != nil {
		return "", wrong("the record of %s: %v", domain, err)
	}
	for _, d := range r.directives {
		matches, err := c.matches(d, domain)
		if err != nil {
			return "", err
		}
		if matches {
			return d.result, nil
		}
	}
	if r.redirect == "" {
		return Neutral, nil
	}
	if err := c.count(); err != nil {
		return "", err
	}
	target, err := c.expand(r.redirect, domain)
	if err != nil {
		return "", err
	}
	result, err := c.host(target)
	if result == None {
		return "", wrong("%s points to %s, which has no record", domain, target)
	}
	return result, err
}

// record gives the SPF record of a domain, or nothing.
func (c *check) record(domain string) (string, error) {
	texts, err := c.dns.LookupTXT(c.ctx, domain+".")
	if err != nil {
		return "", c.temporary(err, domain)
	}
	found := ""
	for _, text := range texts {
		version, _, _ := strings.Cut(text, " ")
		if !strings.EqualFold(version, "v=spf1") {
			continue
		}
		if found != "" {
			return "", wrong("%s has more than one record", domain)
		}
		found = text
	}
	return found, nil
}

// temporary gives nothing when DNS says that there is nothing, and otherwise the problem.
func (c *check) temporary(err error, name string) error {
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return nil
	}
	return &problem{TempError, "DNS does not answer: " + name}
}

// count counts a term that needs DNS.
func (c *check) count() error {
	if c.lookups++; c.lookups > maxLookups {
		return wrong("more than %d lookups", maxLookups)
	}
	return nil
}

// found counts a lookup that found nothing.
func (c *check) found(n int) error {
	if n == 0 {
		if c.void++; c.void > maxVoid {
			return wrong("more than %d lookups find nothing", maxVoid)
		}
	}
	return nil
}

// matches tells whether the server is one of those in a directive.
func (c *check) matches(d directive, domain string) (bool, error) {
	switch d.name {
	case "all":
		return true, nil
	case "ip4", "ip6":
		return d.network.Contains(c.ip), nil
	}
	if err := c.count(); err != nil {
		return false, err
	}
	name := domain
	if d.domain != "" {
		var err error
		if name, err = c.expand(d.domain, domain); err != nil {
			return false, err
		}
	}
	switch d.name {
	case "include":
		result, err := c.host(name)
		if result == None {
			return false, wrong("%s includes %s, which has no record", domain, name)
		}
		return result == Pass, err
	case "a":
		list, err := c.addresses(c.family, name)
		if err == nil && c.family == "ip4" {
			// A name that only has addresses of the other kind is no mistake, and DNS says the
			// same about it. Nearly all have one of IPv4.
			err = c.found(len(list))
		}
		return c.contains(list, d), err
	case "mx":
		return c.matchesMX(d, name)
	case "ptr":
		for _, n := range c.validated() {
			if below(n, name) {
				return true, nil
			}
		}
		return false, nil
	default: // exists
		list, err := c.addresses("ip4", name)
		if err == nil {
			err = c.found(len(list))
		}
		return len(list) > 0, err
	}
}

func (c *check) matchesMX(d directive, name string) (bool, error) {
	if !validName(name) {
		return false, nil
	}
	servers, err := c.dns.LookupMX(c.ctx, name+".")
	if err != nil && len(servers) == 0 {
		if err := c.temporary(err, name); err != nil {
			return false, err
		}
	}
	if err := c.found(len(servers)); err != nil {
		return false, err
	}
	if len(servers) > maxNames {
		return false, wrong("%s has more than %d mail servers", name, maxNames)
	}
	for _, server := range servers {
		list, err := c.addresses(c.family, strings.TrimSuffix(server.Host, "."))
		if err != nil || c.contains(list, d) {
			return err == nil, err
		}
	}
	return false, nil
}

// addresses gives the addresses of a name, and none when it is not a name.
func (c *check) addresses(family, name string) ([]netip.Addr, error) {
	if !validName(name) {
		return nil, nil
	}
	list, err := c.dns.LookupNetIP(c.ctx, family, name+".")
	if err != nil {
		return nil, c.temporary(err, name)
	}
	return list, nil
}

// contains tells whether the server is in the network of one of the addresses.
func (c *check) contains(list []netip.Addr, d directive) bool {
	bits := d.bits4
	if c.bits == 128 {
		bits = d.bits6
	}
	for _, ip := range list {
		if network, err := ip.Unmap().Prefix(bits); err == nil && network.Contains(c.ip) {
			return true
		}
	}
	return false
}

// validated gives the names of the server that have its address in turn (RFC 7208, 5.5).
// When DNS does not answer there are none.
func (c *check) validated() []string {
	if c.namesKnown {
		return c.names
	}
	c.namesKnown = true
	names, _ := c.dns.LookupAddr(c.ctx, c.ip.String())
	for _, name := range names[:min(len(names), maxNames)] {
		name = strings.TrimSuffix(name, ".")
		list, _ := c.addresses(c.family, name)
		for _, ip := range list {
			if ip.Unmap() == c.ip {
				c.names = append(c.names, name)
				break
			}
		}
	}
	return c.names
}

// below tells whether a name is the domain or is in it.
func below(name, domain string) bool {
	name, domain = strings.ToLower(name), strings.ToLower(domain)
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// validName tells whether DNS can have a name.
func validName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	// With macros a name can have spaces.
	return !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r > '~' })
}
