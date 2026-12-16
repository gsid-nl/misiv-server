// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
)

// A message that goes on to another server cannot keep its envelope sender: that server asks
// SPF whether this one may send for the domain of the sender, and it may not. So the sender
// becomes an address in the domain that forwards (the Sender Rewriting Scheme):
//
//	srs0=<signature>=<number of the message>@<domain>
//
// A bounce to that address goes on to the original sender, whom the database still knows. So
// the address does not have to tell the next server who that is, and is never too long. It
// works as long as the message is in the database, which is a month after it was delivered.
const srsPrefix = "srs0="

var srsEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// srsAddress gives the address that bounces of a forwarded message go to.
func srsAddress(key []byte, outgoing uint64, domain string) address.Address {
	number := strconv.FormatUint(outgoing, 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(number + "@" + domain))
	// 80 bits. Lower case, like all addresses of this server; a server that changes that does
	// no harm.
	signature := strings.ToLower(srsEncoding.EncodeToString(mac.Sum(nil)[:10]))
	return address.Address{Local: srsPrefix + signature + "=" + number, Domain: domain}
}

// bouncesTo gives the original sender of the forwarded message that srsAddress made an
// address for, or ErrNotFound when it did not, or that message is not known any more.
func (s *Store) bouncesTo(ctx context.Context, a address.Address) (address.Address, error) {
	rest, ok := strings.CutPrefix(a.Local, srsPrefix)
	_, number, _ := strings.Cut(rest, "=")
	id, err := strconv.ParseUint(number, 10, 64)
	if !ok || err != nil {
		return address.Address{}, ErrNotFound
	}
	key, err := s.srsKey(ctx)
	if err != nil {
		return address.Address{}, err
	}
	if !hmac.Equal([]byte(srsAddress(key, id, a.Domain).Local), []byte(a.Local)) {
		return address.Address{}, ErrNotFound
	}
	// Not when nobody wants to hear about it: the sender may be somebody else's address.
	var sender string
	if err := s.db.QueryRowContext(ctx, `SELECT o.sender FROM outgoing o WHERE o.id = ? AND o.forwarded_for <> '' AND EXISTS (
		SELECT 1 FROM deliveries d JOIN recipients r ON r.delivery_id = d.id WHERE d.outgoing_id = o.id AND r.notify & ? <> 0)`,
		id, NotifyFailure).Scan(&sender); err != nil {
		return address.Address{}, notFound(err)
	}
	to, err := address.ParseRemote(sender)
	if err != nil {
		return address.Address{}, ErrNotFound
	}
	return to, nil
}

// srsKey gives the key that signs these addresses.
func (s *Store) srsKey(ctx context.Context) ([]byte, error) {
	return s.secret(ctx, "srs", func() ([]byte, error) {
		key := make([]byte, 32)
		rand.Read(key)
		return key, nil
	})
}

// secret gives a secret of this installation, the same one for all its servers. It is made when it
// is first needed.
func (s *Store) secret(ctx context.Context, name string, create func() ([]byte, error)) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if known, ok := s.secrets[name]; ok {
		return known, nil
	}
	var value []byte
	read := func() error {
		return s.db.QueryRowContext(ctx, "SELECT value FROM secrets WHERE name = ?", name).Scan(&value)
	}
	err := read()
	if errors.Is(err, sql.ErrNoRows) {
		made, err := create()
		if err != nil {
			return nil, err
		}
		// Another server can be doing the same: the first one wins.
		if _, err := s.exec(ctx, "INSERT INTO secrets (name, value, created_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE name = name", name, made, s.now()); err != nil {
			return nil, fmt.Errorf("making the secret %s: %w", name, err)
		}
		if err := read(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	s.secrets[name] = value
	return value, nil
}
