// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package outbox takes the mail that people send, in the same way for SMTP and JMAP: it
// checks that the sender may use the addresses, completes and signs the message, and puts it
// in the queue folder. The role queue stores it and tells the queue of the role delivery,
// with Publish, and that one does the rest.
package outbox

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/arc"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/queuedir"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

var (
	// ErrSender: the address for bounces is not one of the account.
	ErrSender = errors.New("the sender is not an address of this account")
	// ErrFrom: the address in From is not one of the account.
	ErrFrom = errors.New("the address in From is not an address of this account")
	// ErrTooMany: the account sent to its maximum of recipients in the last hour.
	ErrTooMany = errors.New("too many recipients in one hour")
	// ErrAddress: the recipient is not a mail address.
	ErrAddress = errors.New("this is not a valid address")
	// ErrNoUser: the recipient does not exist, in a domain of this server.
	ErrNoUser = errors.New("this address does not exist")
)

const (
	dateFormat = "Mon, 02 Jan 2006 15:04:05 -0700"
	// keysFor is how long the DKIM keys of a domain are remembered: reading them is slow.
	keysFor = time.Minute
	// countFor is how long it is remembered how much an account sent. Until then other
	// servers do not see what this one adds to it.
	countFor = time.Minute
	// allowedFor is how long an address is known to be one of an account, and a domain to be
	// one of another server.
	allowedFor = 5 * time.Second
)

// Queue is told which deliveries there are. See package queue.
type Queue interface {
	Add(ctx context.Context, due []store.Due) error
}

// Direct takes deliveries that are due now, when this process can begin with them at once. When
// it says false the queue gets them. See package delivery.
type Direct interface{ Offer(store.Due) bool }

// Options are what an Outbox needs.
type Options struct {
	Hostname string
	Store    *store.Store
	Queue    Queue
	// Direct can be nil.
	Direct  Direct
	Spooler *blob.Spooler
	// Folder is the queue folder.
	Folder queuedir.Putter
	Log    *slog.Logger
	// RecipientsPerHour is how many an account may send to: who stole a password sends as
	// much as it can. 0 is no limit. An account can have a limit of its own (store.Account).
	RecipientsPerHour int
}

// Outbox is safe for use by many connections at once.
type Outbox struct {
	Options
	publisher
	now func() time.Time
	// perHour is RecipientsPerHour, which SetRecipientsPerHour changes.
	perHour atomic.Int64

	mu   sync.Mutex
	keys map[string]keys
	sent map[uint64]*sent
	// allowed are addresses that an account could send as a moment ago: the same one is in the
	// envelope and in From, and a program often sends more than one message.
	allowed map[sender]allowance
	// elsewhere are domains that are not of this server.
	elsewhere map[string]time.Time
}

type sender struct {
	account uint64
	address address.Address
}

type allowance struct {
	until time.Time
	// own: it is one of the addresses of the account, not one in a domain it sends as.
	own bool
}

type keys struct {
	list  []arc.Key
	until time.Time
}

// sent is how many recipients an account had in the last hour, and how many it can have: 0 is
// no limit.
type sent struct {
	count, limit int
	until        time.Time
}

// New makes an Outbox. Close it when nobody sends any more.
func New(o Options) *Outbox {
	b := &Outbox{Options: o, now: time.Now, keys: map[string]keys{}, sent: map[uint64]*sent{}, allowed: map[sender]allowance{}, elsewhere: map[string]time.Time{}}
	b.perHour.Store(int64(o.RecipientsPerHour))
	b.publisher.start(o.Queue, o.Direct, o.Log)
	return b
}

// SetRecipientsPerHour changes RecipientsPerHour, for the settings that are read again. An
// account that sent a moment ago gets it within a minute.
func (b *Outbox) SetRecipientsPerHour(n int) { b.perHour.Store(int64(n)) }

// Message is a message that somebody sends.
type Message struct {
	Account uint64
	// Sender is the address for bounces; empty when there must be none.
	Sender string
	// Recipients are those of Recipient.
	Recipients []store.NewRecipient
	EnvelopeID string
	// UTF8: the servers on the way must know SMTPUTF8 when the header is not in ASCII.
	UTF8 bool
	// HeaderOnly: a bounce must have the header of the message, and not the rest.
	HeaderOnly bool
	// AnyEncryption: it goes whatever the domain of a recipient asks of the encryption.
	AnyEncryption bool
	// SendAt is when it goes; zero is now.
	SendAt time.Time
	// Submission is what a JMAP client wants to know of it later, or nil.
	Submission *store.NewSubmission
	// Protocol is how it came in, for the Received field. Empty when that has no name.
	Protocol string

	// Content has the bytes, with CRLF line ends. Spool is the same when they are not stored
	// yet, otherwise Blob says what they are.
	Content io.ReaderAt
	Spool   *blob.Spool
	Blob    blob.Ref
}

// Sent is a message that is on its way.
type Sent struct {
	ID uint64
	// MessageID is the one in the header.
	MessageID string
	Size      int64
	SendAt    time.Time
}

// MaySendAs tells whether the account may send as an address: one of its own, those it gets
// mail for, so also ada+shop@example.com, or any in a domain that it sends as (store.SendsAs).
// If not, it is ErrSender.
func (b *Outbox) MaySendAs(ctx context.Context, account uint64, addr string) error {
	_, err := b.mayUse(ctx, account, addr)
	return err
}

// mayUse is MaySendAs, and tells whether the address is one of the account's own.
func (b *Outbox) mayUse(ctx context.Context, account uint64, addr string) (own bool, err error) {
	a, err := address.Parse(addr)
	if err != nil {
		return false, ErrSender
	}
	now := b.now()
	b.mu.Lock()
	known := b.allowed[sender{account, a}]
	b.mu.Unlock()
	if now.Before(known.until) {
		return known.own, nil
	}
	owner, err := b.Store.Owner(ctx, a)
	switch {
	case err == nil && owner == account:
		own = true
	case err == nil, errors.Is(err, store.ErrNotFound):
		yes, err := b.Store.SendsAs(ctx, account, a.Domain)
		if err != nil {
			return false, err
		}
		if !yes {
			return false, ErrSender
		}
	default:
		return false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.allowed) >= 10_000 {
		clear(b.allowed)
	}
	b.allowed[sender{account, a}] = allowance{now.Add(allowedFor), own}
	return own, nil
}

// Recipient reads the address of a recipient. One that does not exist here is ErrNoUser:
// whoever sends hears it at once, instead of in a bounce.
func (b *Outbox) Recipient(ctx context.Context, addr string) (address.Address, error) {
	to, err := address.ParseRemote(addr)
	if err != nil {
		return to, ErrAddress
	}
	local, err := address.Parse(addr)
	if err != nil {
		return to, nil // the quoted form, which no mailbox here has
	}
	now := b.now()
	b.mu.Lock()
	known := now.Before(b.elsewhere[local.Domain])
	b.mu.Unlock()
	if known {
		return to, nil
	}
	switch _, err = b.Store.Route(ctx, local, 0, false); {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrLoop):
		return to, ErrNoUser
	case errors.Is(err, store.ErrOverQuota):
		return to, nil
	case errors.Is(err, store.ErrNoDomain):
		b.mu.Lock()
		defer b.mu.Unlock()
		if len(b.elsewhere) >= 10_000 {
			clear(b.elsewhere)
		}
		b.elsewhere[local.Domain] = now.Add(allowedFor)
		return to, nil
	}
	return to, err
}

// Send puts a message in the queue folder. When it returns without an error, the message is
// safe and will be delivered or bounced. The errors besides those above are
// message.ErrHeader and message.ErrAuthor; any other is a problem on this server.
func (b *Outbox) Send(ctx context.Context, m Message) (Sent, error) {
	header, bodyStart, err := message.ReadHeader(io.NewSectionReader(m.Content, 0, 1<<62))
	if err != nil {
		return Sent{}, err
	}
	author, relayed, err := b.checkSender(ctx, m, header)
	if err != nil {
		return Sent{}, err
	}
	if err := b.count(ctx, m.Account, len(m.Recipients)); err != nil {
		return Sent{}, err
	}
	outgoing := store.NewOutgoing{
		Account: m.Account, Content: m.Spool, Blob: m.Blob, Sender: m.Sender, EnvelopeID: m.EnvelopeID, SendAt: m.SendAt, Recipients: m.Recipients,
		Submission: m.Submission,
	}
	if m.HeaderOnly {
		outgoing.Flags |= store.HeaderOnly
	}
	if relayed {
		outgoing.Flags |= store.Relayed
	}
	body := func() io.Reader { return io.NewSectionReader(m.Content, bodyStart, 1<<62) }

	// Nobody may see who else got a copy, so then it is not the message as it came in.
	if slices.ContainsFunc(header, private) {
		header = slices.DeleteFunc(slices.Clone(header), private)
		spool := b.Spooler.New(1 << 62)
		defer spool.Close()
		if err := spool.Fill(size(m), func(w io.Writer) error { return write(w, header, body()) }); err != nil {
			return Sent{}, err
		}
		outgoing.Content, outgoing.Blob = spool, blob.Ref{}
	}

	// The hash of a large message takes a while, and so does what a signature needs: that goes
	// on at the same time.
	hashed := func() error { return nil }
	if spool := outgoing.Content; spool != nil && spool.Size() > 64<<10 {
		var hashing group.Group
		defer hashing.Wait()
		var failed error
		hashing.Go(func() { _, failed = spool.Ref() })
		hashed = func() error { hashing.Wait(); return failed }
	}

	now := b.now()
	added, messageID, err := b.missing(m, header, now)
	if err != nil {
		return Sent{}, err
	}
	signed := slices.Concat(added, header)
	keys, err := b.domainKeys(ctx, author.Domain)
	if err != nil {
		return Sent{}, err
	}
	look := &eightBit{r: body()}
	signatures, err := arc.SignDKIM(signed, look, keys, now)
	if err != nil {
		return Sent{}, fmt.Errorf("signing: %w", err)
	}
	// Without a key nobody read it yet.
	if _, err := io.Copy(io.Discard, look); err != nil {
		return Sent{}, err
	}
	if outgoing.Flags |= headerFlags(header, m.UTF8); look.found {
		outgoing.Flags |= store.EightBit
	}
	if !ascii([]byte(m.Sender)) || slices.ContainsFunc(m.Recipients, func(r store.NewRecipient) bool { return !ascii([]byte(r.Address.Local)) }) {
		outgoing.Flags |= store.SMTPUTF8
	}

	var top strings.Builder
	top.WriteString(signatures)
	for _, f := range added {
		top.Write(f.Raw)
	}
	outgoing.Header = top.String()
	if err := hashed(); err != nil {
		return Sent{}, err
	}
	// The store makes an earlier time now as well, but the queue folder must say when.
	if outgoing.SendAt = outgoing.SendAt.UTC().Truncate(time.Millisecond); outgoing.SendAt.Before(now) {
		outgoing.SendAt = now.UTC().Truncate(time.Millisecond)
	}
	if err := b.put(ctx, &outgoing); err != nil {
		return Sent{}, err
	}
	b.add(m.Account, len(m.Recipients))
	stats.Count(stats.OutMessages, author.Domain)
	stats.Add(stats.OutRecipients, int64(len(m.Recipients)), author.Domain)
	stats.Add(stats.OutBytes, size(m), author.Domain)
	return Sent{ID: outgoing.ID, MessageID: messageID, Size: size(m), SendAt: outgoing.SendAt}, nil
}

// errNoFolder: a server without a queue folder cannot send.
var errNoFolder = errors.New("there is no queue folder")

// put gives a message its number and puts it in the queue folder.
func (b *Outbox) put(ctx context.Context, o *store.NewOutgoing) (err error) {
	if b.Folder == nil {
		return errNoFolder
	}
	if o.ID, err = b.Store.OutgoingID(ctx); err != nil {
		return err
	}
	_, err = b.Folder.Put(queuedir.Envelope{Kind: queuedir.Out, Out: o}, o.Content)
	return err
}

// SendOwn puts a message of the server itself, such as a report, in the queue folder. It has
// a whole header, and no sender, so that there is never an answer to it. It gets the signature of
// the domain in From.
func (b *Outbox) SendOwn(ctx context.Context, m Message) error {
	header, bodyStart, err := message.ReadHeader(io.NewSectionReader(m.Content, 0, 1<<62))
	if err != nil {
		return err
	}
	from, err := header.Author()
	if err != nil {
		return err
	}
	author, err := address.Parse(from)
	if err != nil {
		return message.ErrAuthor
	}
	keys, err := b.domainKeys(ctx, author.Domain)
	if err != nil {
		return err
	}
	now := b.now()
	added, _, err := b.missing(m, header, now)
	if err != nil {
		return err
	}
	look := &eightBit{r: io.NewSectionReader(m.Content, bodyStart, 1<<62)}
	signatures, err := arc.SignDKIM(slices.Concat(added, header), look, keys, now)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	if _, err := io.Copy(io.Discard, look); err != nil {
		return err
	}
	outgoing := store.NewOutgoing{Content: m.Spool, Recipients: m.Recipients, Flags: headerFlags(header, m.UTF8), Header: signatures}
	for _, f := range added {
		outgoing.Header += string(f.Raw)
	}
	if look.found {
		outgoing.Flags |= store.EightBit
	}
	if m.AnyEncryption {
		outgoing.Flags |= store.AnyEncryption
	}
	return b.put(ctx, &outgoing)
}

func size(m Message) int64 {
	if m.Spool != nil {
		return m.Spool.Size()
	}
	return m.Blob.Size
}

// checkSender gives the address in From, when the account may use it and the sender, and tells
// whether one of them is not its own but in a domain it sends as.
func (b *Outbox) checkSender(ctx context.Context, m Message, header message.Header) (author address.Address, relayed bool, err error) {
	from, err := header.Author()
	if err != nil {
		return address.Address{}, false, err
	}
	if author, err = address.Parse(from); err != nil {
		return author, false, message.ErrAuthor
	}
	own, err := b.mayUse(ctx, m.Account, from)
	if err != nil {
		if errors.Is(err, ErrSender) {
			err = ErrFrom
		}
		return author, false, err
	}
	if m.Sender == "" || m.Sender == from {
		return author, !own, nil
	}
	ownSender, err := b.mayUse(ctx, m.Account, m.Sender)
	return author, !own || !ownSender, err
}

// private tells whether a field is only for who sends the message, or is not for them to
// write.
func private(f message.Field) bool {
	return strings.EqualFold(f.Name, "Bcc") || strings.EqualFold(f.Name, "Resent-Bcc") || strings.EqualFold(f.Name, "Return-Path")
}

func write(w io.Writer, header message.Header, body io.Reader) error {
	for _, f := range header {
		if _, err := w.Write(f.Raw); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\r\n"); err != nil {
		return err
	}
	_, err := io.Copy(w, body)
	return err
}

// missing gives the fields to put on top of a message: the trace, and the ones it must have
// and that small programs forget.
func (b *Outbox) missing(m Message, header message.Header, now time.Time) (added message.Header, messageID string, err error) {
	with := ""
	if m.Protocol != "" {
		with = " with " + m.Protocol
	}
	// It does not say where the sender is: that is nobody's business, and the log has it.
	text := fmt.Sprintf("Received: by %s (Misiv)%s;\r\n\t%s\r\n", b.Hostname, with, now.Format(dateFormat))
	if len(header.All("Date")) == 0 {
		text += "Date: " + now.Format(dateFormat) + "\r\n"
	}
	if fields := header.All("Message-ID"); len(fields) > 0 {
		if ids := message.ParseMessageIDs(fields[0].Value()); len(ids) > 0 {
			messageID = ids[0]
		}
	} else {
		messageID = strings.ToLower(rand.Text()) + "@" + b.Hostname
		text += "Message-ID: <" + messageID + ">\r\n"
	}
	added, _, err = message.ReadHeader(strings.NewReader(text + "\r\n"))
	return added, messageID, err
}

// domainKeys gives the keys to sign with for a domain.
func (b *Outbox) domainKeys(ctx context.Context, domain string) ([]arc.Key, error) {
	now := b.now()
	b.mu.Lock()
	known, ok := b.keys[domain]
	b.mu.Unlock()
	if ok && now.Before(known.until) {
		return known.list, nil
	}
	list, err := b.Store.DKIMKeys(ctx, domain)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Not a domain of this server, as with an account that sends as others: their own
		// server has the keys.
		list = nil
	case err != nil:
		return nil, err
	case len(list) == 0:
		b.Log.Warn("mail goes out without a DKIM signature, so others can take it for spam: misiv-server domain:dns makes the keys", "domain", domain)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys[domain] = keys{list, now.Add(keysFor)}
	return list, nil
}

// count refuses a message when it has more recipients than the account has left.
func (b *Outbox) count(ctx context.Context, account uint64, recipients int) error {
	now := b.now()
	b.mu.Lock()
	s := b.sent[account]
	fresh := s != nil && now.Before(s.until)
	b.mu.Unlock()
	if !fresh {
		limit, own, err := b.Store.RecipientsPerHour(ctx, account)
		if err != nil {
			return err
		}
		if !own {
			limit = int(b.perHour.Load())
		}
		n := 0
		if limit > 0 {
			if n, err = b.Store.SentSince(ctx, account, now.Add(-time.Hour)); err != nil {
				return err
			}
		}
		b.mu.Lock()
		if len(b.sent) >= 10_000 {
			clear(b.sent)
		}
		b.sent[account] = &sent{n, limit, now.Add(countFor)}
		b.mu.Unlock()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.sent[account]; s != nil && s.limit > 0 && s.count+recipients > s.limit {
		return ErrTooMany
	}
	return nil
}

func (b *Outbox) add(account uint64, recipients int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.sent[account]; s != nil {
		s.count += recipients
	}
}

// eightBit sees whether there are bytes outside ASCII in what is read through it.
type eightBit struct {
	r     io.Reader
	found bool
}

func (e *eightBit) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if !e.found {
		e.found = !ascii(p[:n])
	}
	return n, err
}

func ascii(p []byte) bool {
	for len(p) >= 8 {
		if binary.LittleEndian.Uint64(p)&0x8080808080808080 != 0 {
			return false
		}
		p = p[8:]
	}
	for _, c := range p {
		if c&0x80 != 0 {
			return false
		}
	}
	return true
}
