// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package testdns is a DNS for tests.
package testdns

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// Records answers with TXT records by name. Broken in a name's records is a server that
// does not answer.
type Records map[string][]string

// Broken stands for a DNS server that does not answer.
const Broken = "\x00broken"

func (r Records) LookupTXT(_ context.Context, name string) ([]string, error) {
	records, ok := r[strings.TrimSuffix(strings.ToLower(name), ".")]
	if !ok {
		return nil, notFound(name)
	}
	if len(records) == 1 && records[0] == Broken {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	return records, nil
}

func (Records) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, notFound(name)
}

// LookupNetIP gives the records that are an address.
func (r Records) LookupNetIP(ctx context.Context, _, name string) ([]netip.Addr, error) {
	records, err := r.LookupTXT(ctx, name)
	var list []netip.Addr
	for _, record := range records {
		if ip, err := netip.ParseAddr(record); err == nil {
			list = append(list, ip)
		}
	}
	if err == nil && len(list) == 0 {
		err = notFound(name)
	}
	return list, err
}

func (Records) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return nil, notFound(addr)
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
