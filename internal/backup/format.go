// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package backup writes a backup of an account in a directory, and puts an account back from one.
// docs/backup-format.md describes the format.
package backup

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// Format is what account.json says it is.
	Format = "misiv-backup"
	// DomainFormat is what domain.json says it is.
	DomainFormat = "misiv-backup-domain"
	// Version is the version of the format that this package writes and reads.
	Version = 1
)

// Names in the directory of a backup.
const (
	accountFile  = "account.json"
	messagesFile = "messages.jsonl"
	domainFile   = "domain.json"
	packsDir     = "packs"
)

// ErrFormat: the directory does not have a backup that this version can read.
var ErrFormat = errors.New("backup: not a backup in a format this server knows")

// Account is account.json.
type Account struct {
	Format       string    `json:"format"`
	Version      int       `json:"version"`
	WrittenAt    time.Time `json:"writtenAt"`
	WrittenBy    string    `json:"writtenBy,omitempty"`
	Name         string    `json:"name,omitempty"`
	Addresses    []Address `json:"addresses"`
	PasswordHash *string   `json:"passwordHash"`
	QuotaBytes   *int64    `json:"quotaBytes"`
	Suspended    bool      `json:"suspended,omitempty"`
	NoReceiving  bool      `json:"noReceiving,omitempty"`
	NoSending    bool      `json:"noSending,omitempty"`
	NoReading    bool      `json:"noReading,omitempty"`
	// SendsAs and RecipientsPerHour are as in store.Account; nil is what the server says.
	SendsAs           []string      `json:"sendsAs,omitempty"`
	RecipientsPerHour *int          `json:"recipientsPerHour,omitempty"`
	Mailboxes         []Mailbox     `json:"mailboxes"`
	SieveScripts      []SieveScript `json:"sieveScripts,omitempty"`
	Identities        []Identity    `json:"identities,omitempty"`
	Vacation          *Vacation     `json:"vacation,omitempty"`
	Forwards          []Forward     `json:"forwards,omitempty"`
	OpenPGPKeys       []OpenPGPKey  `json:"openpgpKeys,omitempty"`
}

// Address is an address of the account.
type Address struct {
	Address string `json:"address"`
	Primary bool   `json:"primary,omitempty"`
}

// Mailbox is a mailbox of the account. ID is only used within the backup.
type Mailbox struct {
	ID          uint64 `json:"id"`
	Parent      uint64 `json:"parent,omitempty"`
	Name        string `json:"name"`
	Role        string `json:"role,omitempty"`
	UIDValidity uint32 `json:"uidValidity"`
	UIDNext     uint32 `json:"uidNext"`
	Subscribed  bool   `json:"subscribed,omitempty"`
}

// SieveScript is a Sieve script of the account.
type SieveScript struct {
	Name    string `json:"name"`
	Active  bool   `json:"active,omitempty"`
	Content string `json:"content"`
}

// Identity is an identity of JMAP.
type Identity struct {
	Name          string `json:"name,omitempty"`
	Email         string `json:"email"`
	ReplyTo       string `json:"replyTo,omitempty"`
	Bcc           string `json:"bcc,omitempty"`
	TextSignature string `json:"textSignature,omitempty"`
	HTMLSignature string `json:"htmlSignature,omitempty"`
}

// Vacation is the vacation response.
type Vacation struct {
	Enabled  bool       `json:"enabled,omitempty"`
	From     *time.Time `json:"fromDate,omitempty"`
	To       *time.Time `json:"toDate,omitempty"`
	Subject  *string    `json:"subject,omitempty"`
	TextBody *string    `json:"textBody,omitempty"`
	HTMLBody *string    `json:"htmlBody,omitempty"`
}

// Forward sends the mail for an address of the account on.
type Forward struct {
	Address  string   `json:"address"`
	To       []string `json:"to"`
	KeepCopy bool     `json:"keepCopy,omitempty"`
}

// OpenPGPKey is the public key that others get for an address of the account.
type OpenPGPKey struct {
	Address string `json:"address"`
	Key     []byte `json:"key"`
}

// Message is a line of messages.jsonl.
type Message struct {
	Blob       string    `json:"blob"`
	Size       int64     `json:"size"`
	ReceivedAt time.Time `json:"receivedAt"`
	Flags      []string  `json:"flags,omitempty"`
	Keywords   []string  `json:"keywords,omitempty"`
	Mailboxes  []Place   `json:"mailboxes"`
}

// Place is a mailbox a message is in, with its UID there.
type Place struct {
	ID  uint64 `json:"id"`
	UID uint32 `json:"uid"`
}

// Domain is domain.json.
type Domain struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	WrittenAt time.Time `json:"writtenAt"`
	WrittenBy string    `json:"writtenBy,omitempty"`
	Domain    string    `json:"domain"`
	CatchAll  string    `json:"catchAll,omitempty"`
	Forwards  []Forward `json:"forwards,omitempty"`
	Accounts  []string  `json:"accounts"`
}

// flagName is a system flag of IMAP with its bit in store.Flags.
type flagName struct {
	flag store.Flags
	name string
}

var flagNames = []flagName{{store.Seen, `\Seen`}, {store.Answered, `\Answered`}, {store.Flagged, `\Flagged`}, {store.Draft, `\Draft`}}

func flagsToNames(f store.Flags) []string {
	var names []string
	for _, n := range flagNames {
		if f&n.flag != 0 {
			names = append(names, n.name)
		}
	}
	return names
}

func namesToFlags(names []string) (store.Flags, error) {
	var f store.Flags
	for _, name := range names {
		i := slices.IndexFunc(flagNames, func(n flagName) bool { return n.name == name })
		if i < 0 {
			return 0, fmt.Errorf("%w: flag %q", ErrFormat, name)
		}
		f |= flagNames[i].flag
	}
	return f, nil
}
