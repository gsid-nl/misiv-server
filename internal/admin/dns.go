// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"context"
	"errors"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// What a DNS record is for.
const (
	ForMX      = "mx"
	ForSPF     = "spf"
	ForDKIM    = "dkim"
	ForDMARC   = "dmarc"
	ForClients = "clients"
	// ForOpenPGP is only there when the server has OpenPGP keys of the domain: programs that find
	// this name do not look for keys elsewhere.
	ForOpenPGP = "openpgp"
	// ForTLSReports is only there when postmaster at the domain of this server is an address here,
	// because that gets the reports.
	ForTLSReports = "tlsrpt"
)

// Record is a DNS record a domain needs.
type Record struct {
	// Purpose is one of the constants above.
	Purpose string `json:"purpose"`
	// Name is the whole name, without a dot at the end.
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  int    `json:"ttl"`
	// Priority is for MX and SRV, the other two only for SRV.
	Priority *int `json:"priority,omitempty"`
	Weight   *int `json:"weight,omitempty"`
	Port     *int `json:"port,omitempty"`
	// Value is a name without a dot at the end, or the text of a TXT record: one text, also when
	// it is longer than the 255 bytes that go in one string of it.
	Value string `json:"value"`
}

const recordTTL = 3600

// Records gives the DNS records a domain needs when its mail is on the server with a hostname.
func Records(ctx context.Context, s *store.Store, hostname, domain string) ([]Record, error) {
	keys, err := s.AllDKIMKeys(ctx, domain)
	if err != nil {
		return nil, err
	}
	txt := func(purpose, name, value string) Record {
		return Record{Purpose: purpose, Name: name, Type: "TXT", TTL: recordTTL, Value: value}
	}
	list := []Record{
		{Purpose: ForMX, Name: domain, Type: "MX", TTL: recordTTL, Priority: new(10), Value: hostname},
		txt(ForSPF, domain, "v=spf1 mx ~all"),
	}
	signs := false
	for _, key := range keys {
		record, err := keyRecord(key.Key)
		if err != nil {
			return nil, err
		}
		list, signs = append(list, record), signs || key.Signs
	}
	if platform, ok := s.PlatformKey(domain); ok && !signs {
		record, err := keyRecord(platform)
		if err != nil {
			return nil, err
		}
		list = append(list, record)
	}
	list = append(list, txt(ForDMARC, "_dmarc."+domain, "v=DMARC1; p=quarantine"))
	to, err := reportsTo(ctx, s, hostname)
	if err != nil {
		return nil, err
	}
	if to != "" {
		list = append(list, txt(ForTLSReports, "_smtp._tls."+domain, "v=TLSRPTv1; rua=mailto:"+to))
	}
	for _, service := range []struct {
		name string
		port int
	}{{"_jmap", 443}, {"_imaps", 993}, {"_submissions", 465}, {"_submission", 587}} {
		list = append(list, Record{
			Purpose: ForClients, Name: service.name + "._tcp." + domain, Type: "SRV", TTL: recordTTL,
			Priority: new(0), Weight: new(1), Port: new(service.port), Value: hostname,
		})
	}
	has, err := s.HasOpenPGPKeys(ctx, domain)
	if has {
		list = append(list, Record{Purpose: ForOpenPGP, Name: openpgp.Host(domain), Type: "CNAME", TTL: recordTTL, Value: hostname})
	}
	return list, err
}

// reportsTo gives the address for what other servers report about this one: postmaster at its name or
// at a domain above it. It is empty when nobody here has that.
func reportsTo(ctx context.Context, s *store.Store, hostname string) (string, error) {
	for domain := hostname; strings.Contains(domain, "."); _, domain, _ = strings.Cut(domain, ".") {
		a := address.Address{Local: "postmaster", Domain: domain}
		_, err := s.Route(ctx, a, 0, false)
		if err == nil {
			return a.String(), nil
		}
		if !errors.Is(err, store.ErrNoDomain) {
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrLoop) || errors.Is(err, store.ErrOverQuota) {
				err = nil
			}
			return "", err
		}
	}
	return "", nil
}

// keyRecord gives the record other servers find the public half of a key in.
func keyRecord(key arc.Key) (Record, error) {
	value, err := key.Record()
	return Record{Purpose: ForDKIM, Name: key.Selector + "._domainkey." + key.Domain, Type: "TXT", TTL: recordTTL, Value: value}, err
}
