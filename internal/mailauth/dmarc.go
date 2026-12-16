// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mailauth

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/gsid-nl/misiv-server/internal/group"
)

// maxWalk is for how many names DNS is asked for the record of one domain.
const maxWalk = 8

// policy is what a domain asks to do with mail that is not from it. Each is one step more
// than the one before.
type policy int

const (
	policyNone policy = iota
	policyQuarantine
	policyReject
)

var policies = map[string]policy{"none": policyNone, "quarantine": policyQuarantine, "reject": policyReject}

// record is a DMARC record (RFC 9989).
type record struct {
	// domain is where it is.
	domain string
	// own is the policy for the domain itself, below for those below it, and missing for
	// those below it that do not exist.
	own, below, missing policy
	// test asks for one step less than the policy.
	test bool
	// strictDKIM and strictSPF ask for the same domain, not just one of the organisation.
	strictDKIM, strictSPF bool
	// psd is y for a name that others register their domains in, like co.uk, n for the
	// domain of an organisation, and u when the record does not say.
	psd byte
	// wrong tells that it has no policy that can be used.
	wrong bool
}

// parseRecord reads a record. It gives nothing for a text that is something else. What is
// wrong in it has the value it would have without.
func parseRecord(domain, text string) *record {
	tags := map[string]string{}
	for i, part := range strings.Split(text, ";") {
		name, value, _ := strings.Cut(part, "=")
		name, value = strings.ToLower(strings.Trim(name, " \t")), strings.Trim(value, " \t")
		if i == 0 && (name != "v" || value != "DMARC1") {
			return nil
		}
		if _, ok := tags[name]; !ok {
			tags[name] = strings.ToLower(value)
		}
	}
	r := &record{domain: domain, psd: 'u', strictDKIM: tags["adkim"] == "s", strictSPF: tags["aspf"] == "s"}
	// Before there was a t, pct=0 was the way to ask for a step less. With another pct no two
	// servers did the same, so it is gone.
	r.test = tags["t"] == "y" || tags["t"] == "" && tags["pct"] == "0"
	if psd := tags["psd"]; psd == "y" || psd == "n" {
		r.psd = psd[0]
	}

	valid := true
	read := func(name string, missing policy) policy {
		value, ok := tags[name]
		if !ok {
			return missing
		}
		p, known := policies[value]
		valid = valid && known
		return p
	}
	_, has := tags["p"]
	r.own = read("p", policyNone)
	r.below = read("sp", r.own)
	r.missing = read("np", r.below)
	if !has || !valid {
		// Who asks for reports is only looking, as it seems.
		r.own, r.below, r.missing = policyNone, policyNone, policyNone
		r.wrong = !hasAddress(tags["rua"])
	}
	return r
}

// hasAddress tells whether there is an address in a list with commas.
func hasAddress(list string) bool {
	for address := range strings.SplitSeq(list, ",") {
		u, err := url.Parse(strings.Trim(address, " \t"))
		if err == nil && u.Scheme != "" && (u.Opaque != "" || u.Host != "") {
			return true
		}
	}
	return false
}

// found is what DNS has for a domain: a record, nothing, or no answer.
type found struct {
	record *record
	err    error
}

// finder finds the records for one message, and asks DNS once for each.
type finder struct {
	ctx   context.Context
	dns   Resolver
	known map[string]found
}

// records finds the records of domains, at the same time.
func (f *finder) records(domains ...string) []found {
	list := make([]found, len(domains))
	var wait group.Group
	for i, domain := range domains {
		if known, ok := f.known[domain]; ok {
			list[i] = known
			continue
		}
		wait.Go(func() { list[i] = f.lookup(domain) })
	}
	wait.Wait()
	for i, domain := range domains {
		f.known[domain] = list[i]
	}
	return list
}

func (f *finder) lookup(domain string) found {
	texts, err := f.dns.LookupTXT(f.ctx, "_dmarc."+domain+".")
	if err != nil {
		if notFound(err) {
			err = nil
		}
		return found{err: err}
	}
	var r *record
	for _, text := range texts {
		next := parseRecord(domain, text)
		if next != nil && r != nil {
			// With two nobody knows which one counts, so none does.
			return found{}
		}
		if next != nil {
			r = next
		}
	}
	if r != nil && r.psd == 'u' && isSuffix(domain) {
		// The record is older than psd. Without this all domains below it would be of one
		// organisation, and could write mail for each other.
		r.psd = 'y'
	}
	return found{record: r}
}

// isSuffix tells whether a registry gives out the names below a domain.
func isSuffix(domain string) bool {
	suffix, registry := publicsuffix.PublicSuffix(domain)
	return suffix == domain && (registry || !strings.Contains(domain, "."))
}

func notFound(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// organisation gives the domain of the organisation that a domain is of (RFC 9989, 4.10.2):
// from the domain up to the top, the last one with a record. It also gives its record, or
// without one that of the registry above it.
func (f *finder) organisation(domain string) (string, *record, error) {
	labels := strings.Split(domain, ".")
	last := func(n int) string { return strings.Join(labels[len(labels)-n:], ".") }
	names := []string{domain}
	for n := min(len(labels), maxWalk) - 1; n > 0; n-- {
		names = append(names, last(n))
	}
	organisation, own := domain, (*record)(nil)
	for i, found := range f.records(names...) {
		r := found.record
		if found.err != nil {
			return "", nil, found.err
		}
		if r == nil {
			continue
		}
		if r.psd == 'y' && i > 0 {
			// The organisation is the one that registered its name here.
			if below := last(strings.Count(names[i], ".") + 2); below != organisation || own == nil {
				return below, r, nil
			}
			return organisation, own, nil
		}
		organisation, own = names[i], r
		if r.psd != 'u' {
			break
		}
	}
	return organisation, own, nil
}

// wish is what a domain asks to do with mail that says it is from that domain. Without a
// record it asks nothing.
type wish struct {
	record *record
	policy policy
	err    error
}

// wish finds what a domain in From asks (RFC 9989, 4.10.1).
func (f *finder) wish(domain string) wish {
	found := f.records(domain)[0]
	r, err := found.record, found.err
	if r == nil && err == nil {
		_, r, err = f.organisation(domain)
	}
	if r == nil || err != nil {
		return wish{err: err}
	}
	p := r.own
	if r.domain != domain {
		p = r.below
		if r.missing != p && !f.exists(domain) {
			p = r.missing
		}
	}
	if r.test && p > policyNone {
		p--
	}
	return wish{record: r, policy: p}
}

// exists tells whether a domain has a server for its mail or an address. When DNS does not
// answer it does.
func (f *finder) exists(domain string) bool {
	servers, err := f.dns.LookupMX(f.ctx, domain+".")
	if len(servers) > 0 || err != nil && !notFound(err) {
		return true
	}
	list, err := f.dns.LookupNetIP(f.ctx, "ip", domain+".")
	return len(list) > 0 || err != nil && !notFound(err)
}

// aligned tells whether a server that may send for the other domain may write mail from the
// author's.
func (f *finder) aligned(author, other string, strict bool) (bool, error) {
	if author == other {
		return true, nil
	}
	// No organisation has a whole top level domain.
	if strict || top(author) != top(other) {
		return false, nil
	}
	a, _, err := f.organisation(author)
	if err != nil {
		return false, err
	}
	b, _, err := f.organisation(other)
	return a == b, err
}

// top gives the last two labels of a domain.
func top(domain string) string {
	i := strings.LastIndexByte(domain, '.')
	return domain[strings.LastIndexByte(domain[:max(i, 0)], '.')+1:]
}

// dmarc decides for a domain in From: SPF or DKIM must pass for it, or for a domain of the
// same organisation.
func (f *finder) dmarc(domain string, wish wish, spf SPF, signatures []DKIM) DMARC {
	result := DMARC{Result: None, Domain: domain}
	r := wish.record
	switch {
	case wish.err != nil:
		result.Result = TempError
		return result
	case r == nil:
		return result
	case r.wrong:
		result.Result = PermError
		return result
	}

	pass, unsure := false, false
	check := func(result, other string, strict bool) {
		if pass || other == "" || result != Pass && result != TempError {
			return
		}
		ok, err := f.aligned(domain, other, strict)
		pass = ok && result == Pass
		unsure = unsure || err != nil || ok
	}
	check(spf.Result, spf.Domain, r.strictSPF)
	for _, s := range signatures {
		check(s.Result, s.Domain, r.strictDKIM)
	}
	switch {
	case pass:
		result.Result = Pass
	case unsure:
		result.Result = TempError
		if wish.policy == policyReject {
			result.Action = Defer
		}
	default:
		result.Result = Fail
		result.Action = map[policy]Action{policyQuarantine: Quarantine, policyReject: Reject}[wish.policy]
	}
	return result
}
