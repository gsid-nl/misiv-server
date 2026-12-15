// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// addKeys makes the DKIM keys of a domain.
func addKeys(ctx context.Context, s *store.Store, domain string) ([]arc.Key, error) {
	keys, err := arc.GenerateKeys(domain, time.Now())
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if err := s.AddDKIMKey(ctx, key); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// showDNS writes the records a domain needs, as lines for a zone file.
func showDNS(ctx context.Context, s *store.Store, hostname, name string, out io.Writer) error {
	if hostname == "" {
		return errors.New("MISIV_HOSTNAME is not set: it is the name of this server in the MX records")
	}
	domain, err := address.Domain(name)
	if err != nil {
		return err
	}
	keys, err := s.DKIMKeys(ctx, domain)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		// The domain is from before this server could send.
		if keys, err = addKeys(ctx, s, domain); err != nil {
			return err
		}
	}
	var text strings.Builder
	comment := func(line string) { text.WriteString("; " + line + "\n") }
	record := func(name, kind, value string) {
		if name != "" {
			name += "."
		}
		fmt.Fprintf(&text, "%s%s. 3600 IN %s %s\n", name, domain, kind, value)
	}
	comment("Mail for " + domain + " comes to this server.")
	record("", "MX", "10 "+hostname+".")
	comment("This server sends mail for the domain (SPF). Add others that do, such as include:example.net.")
	record("", "TXT", quoted("v=spf1 mx ~all"))
	comment("Other servers check its signatures with these (DKIM).")
	for _, key := range keys {
		value, err := key.Record()
		if err != nil {
			return err
		}
		record(key.Selector+"._domainkey", "TXT", quoted(value))
	}
	comment("Mail that says it is from the domain and is not, is spam (DMARC). As long as others send")
	comment("for it without a signature of the domain, use p=none.")
	record("_dmarc", "TXT", quoted("v=DMARC1; p=quarantine"))
	comment("Mail programs find this server with these.")
	record("_jmap._tcp", "SRV", "0 1 443 "+hostname+".")
	record("_submissions._tcp", "SRV", "0 1 465 "+hostname+".")
	record("_submission._tcp", "SRV", "0 1 587 "+hostname+".")
	comment("The IP addresses of " + hostname + " need a PTR record with that name, or others refuse its mail.")
	_, err = io.WriteString(out, text.String())
	return err
}

// quoted writes a TXT record, in parts of at most 255 bytes.
func quoted(value string) string {
	var parts []string
	for len(value) > 255 {
		parts, value = append(parts, `"`+value[:255]+`"`), value[255:]
	}
	return strings.Join(append(parts, `"`+value+`"`), " ")
}
