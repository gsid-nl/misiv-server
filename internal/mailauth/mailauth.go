// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package mailauth checks whether a message comes from the domain it says: SPF, DKIM and
// DMARC, and ARC for a message that was forwarded.
package mailauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/message"
)

// Resolver is what the checks ask DNS; *net.Resolver has it all.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// The results, with the names of RFC 8601.
const (
	None      = "none"
	Pass      = "pass"
	Fail      = "fail"
	TempError = "temperror"
	PermError = "permerror"
)

// maxSignatures is how many DKIM signatures of one message are checked, from the top.
const maxSignatures = 8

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
	IP net.IP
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
	Domain string
	// Helo tells that Domain is the name the server gave, not the envelope sender.
	Helo bool
}

// DKIM is the result for one signature.
type DKIM struct {
	Result string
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
	var r Result
	r.SPF = c.spf(ctx, m)
	var err error
	if r.DKIM, err = c.dkim(ctx, m.Content); err != nil {
		return r, err
	}
	if _, err := m.Content.Seek(m.BodyStart, io.SeekStart); err != nil {
		return r, err
	}
	if r.ARC, err = arc.Verify(ctx, m.Header, m.Content, c.dns.LookupTXT, time.Now()); err != nil {
		return r, err
	}
	r.DMARC = c.dmarc(ctx, m.Author, r)
	if r.DMARC.Action != Accept && c.vouched(r.ARC, r.DMARC.Domain) {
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
		_, results, err := authres.Parse(set.Results)
		if err != nil {
			continue
		}
		for _, r := range results {
			if d, ok := r.(*authres.DMARCResult); ok && d.Value == authres.ResultPass && strings.EqualFold(d.From, domain) {
				passed = true
			}
		}
	}
	return passed
}

func (c *Checker) spf(ctx context.Context, m Message) SPF {
	domain, helo := m.Helo, true
	if at := strings.LastIndexByte(m.MailFrom, '@'); at >= 0 {
		domain, helo = m.MailFrom[at+1:], false
	}
	domain, err := asciiDomain(domain)
	if err != nil {
		return SPF{Result: None}
	}
	result, _ := spf.CheckHostWithSender(m.IP, m.Helo, m.MailFrom, spf.WithContext(ctx), spf.WithResolver(c.dns))
	return SPF{Result: string(result), Domain: domain, Helo: helo}
}

func (c *Checker) dkim(ctx context.Context, content io.Reader) ([]DKIM, error) {
	signatures, err := dkim.VerifyWithOptions(content, &dkim.VerifyOptions{
		LookupTXT:        c.txt(ctx),
		MaxVerifications: maxSignatures,
	})
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		return nil, err
	}
	var list []DKIM
	for _, s := range signatures {
		result := DKIM{Result: Pass}
		switch {
		case dkim.IsTempFail(s.Err):
			result.Result = TempError
		case dkim.IsPermFail(s.Err):
			result.Result = PermError
		case s.Err != nil:
			result.Result = Fail
		}
		if domain, err := asciiDomain(s.Domain); err == nil {
			result.Domain = domain
		} else if result.Result == Pass {
			result.Result = PermError
		}
		list = append(list, result)
	}
	return list, nil
}

func (c *Checker) txt(ctx context.Context) func(string) ([]string, error) {
	return func(name string) ([]string, error) { return c.dns.LookupTXT(ctx, name) }
}

// dmarc follows RFC 7489: one of SPF and DKIM must pass for the domain in From, or for one
// of the same organisation.
func (c *Checker) dmarc(ctx context.Context, author string, r Result) DMARC {
	domain, err := asciiDomain(author[strings.LastIndexByte(author, '@')+1:])
	if err != nil {
		return DMARC{Result: PermError, Action: Quarantine}
	}
	result := DMARC{Domain: domain}
	record, policy, err := c.policy(ctx, domain)
	switch {
	case errors.Is(err, dmarc.ErrNoPolicy):
		result.Result = None
		return result
	case dmarc.IsTempFail(err):
		result.Result = TempError
		return result
	case err != nil:
		result.Result = PermError
		return result
	}

	unsure := r.SPF.Result == TempError && aligned(domain, r.SPF.Domain, record.SPFAlignment)
	pass := r.SPF.Result == Pass && aligned(domain, r.SPF.Domain, record.SPFAlignment)
	for _, s := range r.DKIM {
		if aligned(domain, s.Domain, record.DKIMAlignment) {
			pass = pass || s.Result == Pass
			unsure = unsure || s.Result == TempError
		}
	}
	if pass {
		result.Result = Pass
		return result
	}
	result.Result = Fail
	// pct asks for the policy on a part of the messages, and one step less on the others.
	full := record.Percent == nil || percent() < *record.Percent
	switch {
	case policy != dmarc.PolicyNone && full && unsure:
		result.Result = TempError
		if policy == dmarc.PolicyReject {
			result.Action = Defer
		}
	case policy == dmarc.PolicyReject && full:
		result.Action = Reject
	case policy == dmarc.PolicyReject, policy == dmarc.PolicyQuarantine && full:
		result.Action = Quarantine
	}
	return result
}

// policy gives the record of a domain, or the one of its organisation, and the policy in
// it that is for this domain.
func (c *Checker) policy(ctx context.Context, domain string) (*dmarc.Record, dmarc.Policy, error) {
	options := &dmarc.LookupOptions{LookupTXT: c.txt(ctx)}
	record, err := dmarc.LookupWithOptions(domain, options)
	if err == nil {
		return record, record.Policy, nil
	}
	organisation := organisation(domain)
	if !errors.Is(err, dmarc.ErrNoPolicy) || organisation == domain {
		return nil, "", err
	}
	record, err = dmarc.LookupWithOptions(organisation, options)
	if err != nil {
		return nil, "", err
	}
	if record.SubdomainPolicy != "" {
		return record, record.SubdomainPolicy, nil
	}
	return record, record.Policy, nil
}

func aligned(author, other string, mode dmarc.AlignmentMode) bool {
	if other == "" {
		return false
	}
	return author == other || mode != dmarc.AlignmentStrict && organisation(author) == organisation(other)
}

// organisation gives example.co.uk for mail.example.co.uk.
func organisation(domain string) string {
	if o, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return o
	}
	return domain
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

func percent() int {
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// Header gives the Authentication-Results field (RFC 8601) of the server with this name,
// with its last CRLF.
func (r Result) Header(hostname string) string {
	lines := []string{hostname}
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
	return "Authentication-Results: " + strings.Join(lines, ";\r\n\t") + "\r\n"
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
