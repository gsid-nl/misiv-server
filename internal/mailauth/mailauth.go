// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package mailauth checks whether a message comes from the domain it says: SPF, DKIM and
// DMARC (RFC 9989), and ARC for a message that was forwarded.
package mailauth

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/spf"
)

// Resolver is what the checks ask DNS; *net.Resolver has it all.
type Resolver = spf.Resolver

// The results, with the names of RFC 8601.
const (
	None      = "none"
	Pass      = "pass"
	Fail      = "fail"
	TempError = "temperror"
	PermError = "permerror"
)

// timeout is for all checks of a message together.
const timeout = 30 * time.Second

// Action is what the domain in From asks to do with a message that is not from it.
type Action int

const (
	// Accept: nothing is wrong, or the domain asks for nothing.
	Accept Action = iota
	// Quarantine: put it with the spam.
	Quarantine
	// Reject: refuse it.
	Reject
	// Defer: it would be refused, but DNS did not answer everything. The sender tries again.
	Defer
)

// Message is what the checks need to know of a message.
type Message struct {
	// IP is the address of the server that sent it.
	IP netip.Addr
	// Helo is the name that server gave.
	Helo string
	// MailFrom is the envelope sender; empty for a bounce.
	MailFrom string
	// Author is the address in From.
	Author string
	// Header and Content are the message as it came in, with CRLF line ends. BodyStart is
	// where the body starts in Content.
	Header    message.Header
	Content   io.ReadSeeker
	BodyStart int64
}

// SPF is the result for the envelope sender, or for Helo when there is none.
type SPF struct {
	Result string
	// Reason says why the result is temperror or permerror.
	Reason string
	Domain string
	// Helo tells that Domain is the name the server gave, not the envelope sender.
	Helo bool
}

// DKIM is the result for one signature.
type DKIM struct {
	Result string
	// Reason says why the result is not pass.
	Reason string
	Domain string
}

// DMARC is the result for the domain in From.
type DMARC struct {
	Result string
	Domain string
	// Action is what to do with the message.
	Action Action
	// Forwarded tells that it failed, but that servers we trust forwarded it and say that it
	// passed when they got it. Action is Accept then.
	Forwarded bool
}

// Result is the result of all checks.
type Result struct {
	SPF   SPF
	DKIM  []DKIM
	DMARC DMARC
	ARC   arc.Chain
}

// FromAuthor tells whether it is certain that the message comes from the domain in From. For one that
// says nothing with DMARC, SPF or a signature must pass for exactly that domain.
func (r Result) FromAuthor() bool {
	if r.DMARC.Result != None {
		return r.DMARC.Result == Pass || r.DMARC.Forwarded
	}
	return r.SPF.Result == Pass && r.SPF.Domain == r.DMARC.Domain ||
		slices.ContainsFunc(r.DKIM, func(s DKIM) bool { return s.Result == Pass && s.Domain == r.DMARC.Domain })
}

// Checker checks messages.
type Checker struct {
	dns     Resolver
	trusted []string
}

// New makes a checker. trusted are the domains whose servers are believed in what they say
// about a message they forward (ARC).
func New(dns Resolver, trusted ...string) *Checker { return &Checker{dns: dns, trusted: trusted} }

// Check checks a message. An error means the message could not be read; what DNS does not
// answer is a result.
func (c *Checker) Check(ctx context.Context, m Message) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := m.Content.Seek(m.BodyStart, io.SeekStart); err != nil {
		return Result{}, err
	}

	// Most of the time goes to waiting for DNS, so what can be asked at the same time is.
	var r Result
	var wait group.Group
	wait.Go(func() { r.SPF = c.spf(ctx, m) })
	author, authorErr := asciiDomain(m.Author[strings.LastIndexByte(m.Author, '@')+1:])
	records := finder{ctx: ctx, dns: c.dns, known: map[string]found{}}
	var wish wish
	if authorErr == nil {
		wait.Go(func() { wish = records.wish(author) })
	}
	signatures, chain, err := arc.Verify(ctx, m.Header, m.Content, c.txt, time.Now())
	if err != nil {
		cancel()
	}
	wait.Wait()
	if err != nil {
		return Result{}, err
	}

	r.DKIM, r.ARC = dkim(signatures), chain
	if authorErr != nil {
		r.DMARC = DMARC{Result: PermError, Action: Quarantine}
		return r, nil
	}
	r.DMARC = records.dmarc(author, wish, r.SPF, r.DKIM)
	if r.DMARC.Action != Accept && c.vouched(r.ARC, author) {
		if r.ARC.Result == arc.TempError {
			r.DMARC.Action = Defer
		} else {
			r.DMARC.Action, r.DMARC.Forwarded = Accept, true
		}
	}
	return r, nil
}

// vouched tells whether the servers that forwarded a message say that DMARC passed for the
// domain when they got it. They must all be trusted: whoever makes the first set of a chain
// can write in it what they like.
func (c *Checker) vouched(chain arc.Chain, domain string) bool {
	passed := false
	for _, set := range chain.Sets {
		if !slices.ContainsFunc(c.trusted, func(t string) bool { return strings.EqualFold(set.Sealer, t) }) {
			return false
		}
		results, err := parseResults(set.Results)
		if err != nil {
			continue
		}
		results = slices.DeleteFunc(results, func(r methodResult) bool { return r.method != "dmarc" })
		// Servers say one thing about DMARC. Two is somebody who got something past them.
		if len(results) == 1 && results[0].result == Pass && strings.EqualFold(results[0].properties["header.from"], domain) {
			passed = true
		}
	}
	return passed
}

func (c *Checker) spf(ctx context.Context, m Message) SPF {
	name, sender, helo := m.Helo, "", true
	if at := strings.LastIndexByte(m.MailFrom, '@'); at >= 0 {
		name, sender, helo = m.MailFrom[at+1:], m.MailFrom[:at+1], false
	}
	domain, err := asciiDomain(name)
	if err != nil {
		return SPF{Result: None}
	}
	server := m.Helo
	if helo {
		server = domain
	} else {
		sender += domain
	}
	r := SPF{Domain: domain, Helo: helo}
	if r.Result, err = spf.Check(ctx, c.dns, m.IP, server, sender); err != nil {
		r.Reason = err.Error()
	}
	return r
}

// dkim gives the results with domains that can be compared.
func dkim(signatures []arc.DKIM) []DKIM {
	var list []DKIM
	for _, s := range signatures {
		domain, err := asciiDomain(s.Domain)
		if err != nil && s.Result == Pass {
			s.Result, s.Reason = PermError, err.Error()
		}
		list = append(list, DKIM{Result: s.Result, Reason: s.Reason, Domain: domain})
	}
	return list
}

// txt asks for exactly this name, and not also for one in the domain of this server.
func (c *Checker) txt(ctx context.Context, name string) ([]string, error) {
	return c.dns.LookupTXT(ctx, strings.TrimSuffix(name, ".")+".")
}

// The names of hosts are strict, the names of domains that send mail are not: they have
// underscores.
var lenient = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false))

func asciiDomain(s string) (string, error) {
	name, err := lenient.ToASCII(strings.TrimSuffix(s, "."))
	if err != nil {
		return "", err
	}
	name = strings.ToLower(name)
	if !strings.Contains(name, ".") || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", fmt.Errorf("%q is not a domain", s)
	}
	return name, nil
}

// Header gives the Authentication-Results field (RFC 8601) of the server with this name,
// with its last CRLF.
func (r Result) Header(hostname string) string {
	return "Authentication-Results: " + hostname + ";\r\n\t" + r.Results() + "\r\n"
}

// Results gives what is in that field, without the name of the server.
func (r Result) Results() string {
	var lines []string
	add := func(method, result, property, value string) {
		s := method + "=" + result
		if value != "" {
			s += " " + property + "=" + quote(value)
		}
		lines = append(lines, s)
	}
	property := "smtp.mailfrom"
	if r.SPF.Helo {
		property = "smtp.helo"
	}
	add("spf", r.SPF.Result, property, r.SPF.Domain)
	if len(r.DKIM) == 0 {
		add("dkim", None, "", "")
	}
	for _, s := range r.DKIM {
		add("dkim", s.Result, "header.d", s.Domain)
	}
	result := r.DMARC.Result
	if r.DMARC.Forwarded {
		result += ` reason="passed before it was forwarded (ARC)"`
	}
	add("dmarc", result, "header.from", r.DMARC.Domain)
	if r.ARC.Result != arc.None {
		add("arc", r.ARC.Result, "", "")
	}
	return strings.Join(lines, ";\r\n\t")
}

// quote writes a value the sender chose so that it cannot add a result of its own.
func quote(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._", r)
	}) {
		return s
	}
	return `"` + strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' || r == '"' || r == '\\' {
			return '?'
		}
		return r
	}, s) + `"`
}
