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
	"github.com/gsid-nl/misiv-server/internal/admin"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// purposes says what the records are for, above the first one of each kind.
var purposes = map[string]string{
	admin.ForMX:   "Mail for the domain comes to this server.",
	admin.ForSPF:  "This server sends mail for the domain (SPF). Add others that do, such as include:example.net.",
	admin.ForDKIM: "Other servers check its signatures with these (DKIM).",
	admin.ForDMARC: "Mail that says it is from the domain and is not, is spam (DMARC). As long as others send\n" +
		"; for it without a signature of the domain, use p=none.",
	admin.ForTLSReports: "Others tell here when the encryption of their mail to the domain fails (TLSRPT).",
	admin.ForClients:    "Mail programs find this server with these.",
	admin.ForOpenPGP:    "Others find the OpenPGP keys of the domain here.",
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
	keys, err := s.AllDKIMKeys(ctx, domain)
	if err != nil {
		return err
	}
	if _, platform := s.PlatformKey(domain); len(keys) == 0 && !platform {
		// The domain is from before this server could send.
		made, err := arc.GenerateKeys(domain, time.Now())
		if err != nil {
			return err
		}
		for _, key := range made {
			if err := s.AddDKIMKey(ctx, key, true); err != nil {
				return err
			}
		}
	}
	records, err := admin.Records(ctx, s, hostname, domain)
	if err != nil {
		return err
	}
	var text strings.Builder
	before := ""
	for _, r := range records {
		if r.Purpose != before {
			text.WriteString("; " + purposes[r.Purpose] + "\n")
			before = r.Purpose
		}
		value := r.Value + "."
		if r.Type == "TXT" {
			value = quoted(r.Value)
		}
		for _, number := range []*int{r.Port, r.Weight, r.Priority} {
			if number != nil {
				value = fmt.Sprint(*number, " ", value)
			}
		}
		fmt.Fprintf(&text, "%s. %d IN %s %s\n", r.Name, r.TTL, r.Type, value)
	}
	text.WriteString("; The IP addresses of " + hostname + " need a PTR record with that name, or others refuse its mail.\n")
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
