// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ErrNoName: the name is not in DNS.
var ErrNoName = errors.New("the name does not exist")

// DNS is what is asked of DNS. A name without records of the kind gives none, and no error.
// secure tells whether DNSSEC proves the answer, also when that is that there is nothing.
type DNS interface {
	MX(ctx context.Context, domain string) (records []Record, secure bool, err error)
	Addresses(ctx context.Context, host string) (list []netip.Addr, secure bool, err error)
	TLSA(ctx context.Context, name string) (records []TLSA, secure bool, err error)
	TXT(ctx context.Context, name string) ([]string, error)
}

// Record is an MX record.
type Record struct {
	Host       string
	Preference uint16
}

// TLSA says which certificate a server has (RFC 6698).
type TLSA struct {
	Usage, Selector, Matching uint8
	Data                      []byte
}

const typeTLSA dnsmessage.Type = 52

const (
	queryTimeout = 5 * time.Second
	queryTries   = 2
)

// Resolver asks DNS servers that do the work: Go's own cannot tell whether an answer was
// proven by DNSSEC.
type Resolver struct {
	// Servers are addresses with a port.
	Servers []string
	// TrustAD: the servers check DNSSEC, and nobody can change their answers on the way here.
	TrustAD bool
}

// SystemResolver asks the servers in /etc/resolv.conf. What they say about DNSSEC counts
// when they are on this machine, or when that file says so (trust-ad).
func SystemResolver() (*Resolver, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readResolvConf(f)
}

func readResolvConf(r io.Reader) (*Resolver, error) {
	resolver, local, trusted := &Resolver{}, true, false
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		switch {
		case len(fields) < 2:
		case fields[0] == "nameserver":
			if ip, err := netip.ParseAddr(fields[1]); err == nil {
				resolver.Servers = append(resolver.Servers, netip.AddrPortFrom(ip, 53).String())
				local = local && ip.IsLoopback()
			}
		case fields[0] == "options":
			trusted = trusted || slices.Contains(fields, "trust-ad")
		}
	}
	if len(resolver.Servers) == 0 {
		resolver.Servers = []string{"127.0.0.1:53"}
	}
	resolver.TrustAD = local || trusted
	return resolver, scanner.Err()
}

// MX gives the mail servers of a domain, as DNS has them.
func (r *Resolver) MX(ctx context.Context, domain string) ([]Record, bool, error) {
	answers, secure, err := r.query(ctx, domain, dnsmessage.TypeMX)
	var list []Record
	for _, a := range answers {
		if mx, ok := a.(*dnsmessage.MXResource); ok {
			list = append(list, Record{strings.ToLower(strings.TrimSuffix(mx.MX.String(), ".")), mx.Pref})
		}
	}
	return list, secure, err
}

// Addresses gives the addresses of a server, the ones of IPv4 first: more servers refuse
// mail over IPv6 for a reason that does not count for IPv4 than the other way around.
func (r *Resolver) Addresses(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	var list []netip.Addr
	allSecure := true
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		answers, secure, err := r.query(ctx, host, kind)
		if errors.Is(err, ErrNoName) || err != nil && len(list) == 0 {
			return nil, secure, err
		}
		allSecure = allSecure && secure && err == nil
		for _, a := range answers {
			switch a := a.(type) {
			case *dnsmessage.AResource:
				list = append(list, netip.AddrFrom4(a.A))
			case *dnsmessage.AAAAResource:
				list = append(list, netip.AddrFrom16(a.AAAA).Unmap())
			}
		}
	}
	return list, allSecure, nil
}

// TLSA gives what is said about the certificate at a name such as _25._tcp.mx.example.com.
func (r *Resolver) TLSA(ctx context.Context, name string) ([]TLSA, bool, error) {
	answers, secure, err := r.query(ctx, name, typeTLSA)
	var list []TLSA
	for _, a := range answers {
		if u, ok := a.(*dnsmessage.UnknownResource); ok && len(u.Data) > 3 {
			list = append(list, TLSA{u.Data[0], u.Data[1], u.Data[2], u.Data[3:]})
		}
	}
	return list, secure, err
}

// TXT gives the texts at a name.
func (r *Resolver) TXT(ctx context.Context, name string) ([]string, error) {
	answers, _, err := r.query(ctx, name, dnsmessage.TypeTXT)
	var list []string
	for _, a := range answers {
		if txt, ok := a.(*dnsmessage.TXTResource); ok {
			list = append(list, strings.Join(txt.TXT, ""))
		}
	}
	return list, err
}

// query gives the records of a kind at a name, also when the name is an alias.
func (r *Resolver) query(ctx context.Context, name string, kind dnsmessage.Type) (answers []dnsmessage.ResourceBody, secure bool, err error) {
	target, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, false, fmt.Errorf("DNS: %.80q: %w", name, err)
	}
	for range queryTries {
		for _, server := range r.Servers {
			var m *dnsmessage.Message
			if m, err = ask(ctx, server, target, kind); err != nil {
				if ctx.Err() != nil {
					return nil, false, ctx.Err()
				}
				continue
			}
			secure = r.TrustAD && m.AuthenticData
			switch m.RCode {
			case dnsmessage.RCodeSuccess:
				for _, a := range m.Answers {
					if a.Header.Type == kind {
						answers = append(answers, a.Body)
					}
				}
				return answers, secure, nil
			case dnsmessage.RCodeNameError:
				return nil, secure, fmt.Errorf("%s: %w", name, ErrNoName)
			}
			err = fmt.Errorf("DNS: %s: the server answers %s", name, strings.TrimPrefix(m.RCode.String(), "RCode"))
		}
	}
	return nil, false, err
}

// ask asks one server, over TCP when the answer does not fit in a packet.
func ask(ctx context.Context, server string, name dnsmessage.Name, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	id := uint16(rand.Uint32())
	// AD in a question asks for AD in the answer (RFC 6840, 5.7).
	b := dnsmessage.NewBuilder(make([]byte, 2, 514), dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.StartQuestions()
	if err := b.Question(question); err != nil {
		return nil, err
	}
	b.StartAdditionals()
	var options dnsmessage.ResourceHeader
	options.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	if err := b.OPTResource(options, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	packet, err := b.Finish()
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(packet, uint16(len(packet)-2))

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	m, err := exchange(ctx, "udp", server, packet[2:], id, question)
	if err == nil && m.Truncated {
		m, err = exchange(ctx, "tcp", server, packet, id, question)
	}
	return m, err
}

func exchange(ctx context.Context, network, server string, packet []byte, id uint16, question dnsmessage.Question) (*dnsmessage.Message, error) {
	conn, err := new(net.Dialer).DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err := conn.Write(packet); err != nil {
		return nil, err
	}
	buffer := make([]byte, 64<<10)
	for {
		var n int
		if network == "tcp" {
			if _, err = io.ReadFull(conn, buffer[:2]); err == nil {
				n, err = io.ReadFull(conn, buffer[:binary.BigEndian.Uint16(buffer)])
			}
		} else {
			n, err = conn.Read(buffer)
		}
		if err != nil {
			return nil, err
		}
		var m dnsmessage.Message
		err := m.Unpack(buffer[:n])
		// Anything else is not the answer to this question, and somebody may try to guess it.
		if err == nil && m.ID == id && m.Response && len(m.Questions) == 1 && m.Questions[0].Type == question.Type &&
			strings.EqualFold(m.Questions[0].Name.String(), question.Name.String()) {
			return &m, nil
		}
		if network == "tcp" {
			return nil, errors.New("DNS: the server gave the answer to another question")
		}
	}
}
