// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package outbox

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Incoming is a message that addresses here forward to other servers. It goes on as it came
// in, so the signature of its sender stays good, with a few fields on top.
type Incoming struct {
	Header message.Header
	// Body gives the body from its start.
	Body func() io.Reader
	// Offset is where what goes on starts in the bytes that are stored.
	Offset int64
	// Sender, Flags and EnvelopeID are those of the message that came in, and Notify what its
	// sender wants to hear. A sender that may be somebody else's address must hear nothing.
	Sender     string
	Flags      store.OutgoingFlags
	EnvelopeID string
	Notify     store.Notify
	// Checked tells that this server checked where the message comes from, with these results
	// (without the name of the server) and this ARC chain. It is not for mail from here.
	Checked bool
	Results string
	Chain   arc.Chain
}

// Forward makes the messages that go on. The store takes them together with the message in the
// mailboxes here (store.Deliver), and then they are for Publish.
func (b *Outbox) Forward(ctx context.Context, m Incoming, forwards []store.Forward) ([]store.NewOutgoing, error) {
	var list []store.NewOutgoing
	for _, f := range forwards {
		seal, err := b.seal(ctx, m, f.Address.Domain)
		if err != nil {
			return nil, fmt.Errorf("forwarding for %s: %w", f.Address, err)
		}
		o := store.NewOutgoing{
			Offset: m.Offset, Header: "Delivered-To: " + trace(f.Address) + "\r\n" + seal,
			Sender: m.Sender, ForwardedFor: f.Address.String(), Flags: m.Flags, EnvelopeID: m.EnvelopeID,
		}
		for _, to := range f.To {
			if !ascii([]byte(to.Local)) {
				o.Flags |= store.SMTPUTF8
			}
			o.Recipients = append(o.Recipients, store.NewRecipient{Address: to, Notify: m.Notify})
		}
		list = append(list, o)
	}
	return list, nil
}

// seal gives the ARC set for a message, with the key of the domain that forwards it. It is
// empty for a message from here, and for one whose chain is broken: nothing can repair that.
func (b *Outbox) seal(ctx context.Context, m Incoming, domain string) (string, error) {
	if !m.Checked || m.Chain.Result != arc.None && m.Chain.Result != arc.Pass {
		return "", nil
	}
	keys, err := b.domainKeys(ctx, domain)
	if err != nil {
		return "", err
	}
	// Not every server that reads ARC knows Ed25519.
	i := slices.IndexFunc(keys, func(k arc.Key) bool { _, ok := k.Signer.(*rsa.PrivateKey); return ok })
	if i < 0 {
		return "", nil
	}
	sealer := arc.Sealer{Hostname: b.Hostname, Key: keys[i]}
	seal, err := sealer.Seal(m.Header, m.Body(), m.Chain, m.Results, b.now())
	if err != nil && len(m.Chain.Sets) > 0 {
		// The chain is too long: the message goes on without.
		b.Log.Warn("a forwarded message goes on without an ARC set", "domain", domain, "error", err)
		return "", nil
	}
	return seal, err
}

// Publish tells the queue about deliveries that are in the database. It must not be called
// after Close.
func (b *Outbox) Publish(due []store.Due) { b.publish(due) }

// Contents gives the flags for a message that came in. utf8 tells that its sender used
// SMTPUTF8.
func Contents(header message.Header, body io.Reader, utf8 bool) (store.OutgoingFlags, error) {
	flags := headerFlags(header, utf8)
	look := &eightBit{r: body}
	if _, err := io.Copy(io.Discard, look); err != nil {
		return 0, err
	}
	if look.found {
		flags |= store.EightBit
	}
	return flags, nil
}

func headerFlags(header message.Header, utf8 bool) (flags store.OutgoingFlags) {
	if slices.ContainsFunc(header, func(f message.Field) bool { return !ascii(f.Raw) }) {
		flags = store.EightBit
		if utf8 {
			flags |= store.SMTPUTF8
		}
	}
	return flags
}

// trace is what Delivered-To says about an address that forwards. A message that has it
// already went through that address before. Letters outside ASCII are not for the header of
// somebody else's message, so then it is a name that only this server knows.
func trace(a address.Address) string {
	if !ascii([]byte(a.Local)) {
		hash := sha256.Sum256([]byte(a.Local))
		a.Local = "utf8-" + hex.EncodeToString(hash[:10])
	}
	return a.String()
}

// WithoutLoops takes out the forwards that a message went through before, and gives the
// addresses of those.
func WithoutLoops(header message.Header, forwards []store.Forward) (rest []store.Forward, loops []string) {
	before := header.All("Delivered-To")
	for _, f := range forwards {
		if slices.ContainsFunc(before, func(field message.Field) bool {
			return strings.EqualFold(strings.Trim(field.Value(), "<>"), trace(f.Address))
		}) {
			loops = append(loops, f.Address.String())
		} else {
			rest = append(rest, f)
		}
	}
	return rest, loops
}
