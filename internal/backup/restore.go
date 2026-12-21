// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/openpgp"
	"github.com/gsid-nl/misiv-server/internal/segment"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// restoreBatch is how many messages, or bytes of them, Restore adds at a time.
const (
	restoreBatch      = 100
	restoreBatchBytes = 64 << 20
)

// RestoreOptions are what Restore needs.
type RestoreOptions struct {
	Store   *store.Store
	Spooler *blob.Spooler
	// Out gets what Restore did, and what it left out.
	Out io.Writer
}

// Read reads account.json of a backup.
func Read(dir string) (Account, error) {
	var about Account
	data, err := os.ReadFile(filepath.Join(dir, accountFile))
	if err != nil {
		return about, err
	}
	if err := json.Unmarshal(data, &about); err != nil {
		return about, fmt.Errorf("%w: %s: %v", ErrFormat, accountFile, err)
	}
	if about.Format != Format {
		return about, fmt.Errorf("%w: %s is not of %s", ErrFormat, accountFile, Format)
	}
	if about.Version != Version {
		return about, fmt.Errorf("%w: version %d, this server knows %d", ErrFormat, about.Version, Version)
	}
	return about, nil
}

// Restored is the account that Restore made.
type Restored struct {
	Account             uint64
	Address             address.Address
	Messages, Mailboxes int
}

// Restore makes an account from the backup in dir, with the address as, or the primary address of
// the backup when as is empty. That account must not exist. The other addresses of the backup are
// added to it when their domains are here and no account has them yet.
func Restore(ctx context.Context, o RestoreOptions, dir string, as address.Address) (Restored, error) {
	var done Restored
	about, err := Read(dir)
	if err != nil {
		return done, err
	}
	addresses := make([]address.Address, 0, len(about.Addresses))
	for _, a := range about.Addresses {
		parsed, err := address.Parse(a.Address)
		if err != nil {
			return done, fmt.Errorf("%w: address %q: %v", ErrFormat, a.Address, err)
		}
		if a.Primary {
			addresses = slices.Insert(addresses, 0, parsed)
		} else {
			addresses = append(addresses, parsed)
		}
	}
	if as == (address.Address{}) {
		if len(addresses) == 0 {
			return done, fmt.Errorf("%w: an account without an address", ErrFormat)
		}
		as = addresses[0]
	}
	done.Address = as
	if _, err := o.Store.FindAccount(ctx, as); err == nil {
		return done, fmt.Errorf("%s has an account already: restore under another address, or remove that account first", as)
	} else if !errors.Is(err, store.ErrNotFound) {
		return done, err
	}
	if has, err := o.Store.HasDomain(ctx, as.Domain); err != nil {
		return done, err
	} else if !has {
		return done, fmt.Errorf("the domain %s is not here: domain:add %s first", as.Domain, as.Domain)
	}
	p, err := readPacks(dir)
	if err != nil {
		return done, err
	}
	// Every message first, so that nothing is made of a backup that cannot be read.
	messages, err := readMessages(dir, p)
	if err != nil {
		return done, err
	}

	n := store.NewAccount{Address: as, Name: about.Name}
	if about.PasswordHash != nil {
		n.PasswordHash = *about.PasswordHash
	}
	if about.QuotaBytes != nil {
		n.Quota = *about.QuotaBytes
	}
	account, err := o.Store.AddAccount(ctx, n)
	if err != nil {
		return done, err
	}
	done.Account = account
	r := &restorer{RestoreOptions: o, account: account, packs: p, open: map[uint64]*segment.Segment{}}
	defer r.close()
	if about.Suspended || about.NoReceiving || about.NoSending || about.NoReading || len(about.SendsAs) > 0 || about.RecipientsPerHour != nil {
		u := store.AccountUpdate{Suspended: &about.Suspended, NoReceiving: &about.NoReceiving, NoSending: &about.NoSending, NoReading: &about.NoReading,
			SendsAs: &about.SendsAs, RecipientsPerHour: about.RecipientsPerHour}
		if err := o.Store.UpdateAccount(ctx, account, u); err != nil {
			return done, err
		}
	}
	mine := map[address.Address]bool{as: true}
	for _, a := range addresses {
		if a == as {
			continue
		}
		switch err := o.Store.AddAddress(ctx, account, a); {
		case err == nil:
			mine[a] = true
		case errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrNotFound):
			fmt.Fprintf(o.Out, "%s is left out: its domain is not here, or another account has it\n", a)
		default:
			return done, err
		}
	}
	mailboxes, err := r.mailboxes(ctx, about.Mailboxes)
	if err != nil {
		return done, err
	}
	if done.Messages, err = r.messages(ctx, messages, mailboxes); err != nil {
		return done, err
	}
	done.Mailboxes = len(mailboxes)
	for _, m := range about.Mailboxes {
		if err := o.Store.RaiseUIDNext(ctx, account, mailboxes[m.ID], m.UIDNext); err != nil {
			return done, err
		}
	}
	return done, r.settings(ctx, about, mine)
}

// message is a message of the backup, with where its bytes are.
type message struct {
	Message
	id     blob.ID
	packed packed
}

// readMessages reads messages.jsonl, and finds the bytes of every message in the packs.
func readMessages(dir string, p *packs) ([]message, error) {
	f, err := os.Open(filepath.Join(dir, messagesFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 64<<10), 16<<20)
	var list []message
	for n := 1; lines.Scan(); n++ {
		var m message
		if err := json.Unmarshal(lines.Bytes(), &m.Message); err != nil {
			return nil, fmt.Errorf("%w: %s line %d: %v", ErrFormat, messagesFile, n, err)
		}
		id, err := blob.ParseID(m.Blob)
		if err != nil {
			return nil, fmt.Errorf("%w: %s line %d: %v", ErrFormat, messagesFile, n, err)
		}
		var ok bool
		if m.packed, ok = p.where[id]; !ok {
			return nil, fmt.Errorf("%w: %s line %d: blob %s is in no pack", ErrFormat, messagesFile, n, id)
		}
		m.id = id
		list = append(list, m)
	}
	return list, lines.Err()
}

// restorer puts the parts of an account back.
type restorer struct {
	RestoreOptions
	account uint64
	packs   *packs
	open    map[uint64]*segment.Segment
}

func (r *restorer) close() {
	for _, seg := range r.open {
		seg.Close()
	}
}

// mailboxes makes the mailboxes, a parent before what is in it, and removes those that a new
// account has and the backup does not. It gives the mailbox for every ID of the backup.
func (r *restorer) mailboxes(ctx context.Context, list []Mailbox) (map[uint64]uint64, error) {
	made := map[uint64]uint64{}
	for len(made) < len(list) {
		before := len(made)
		for _, m := range list {
			if _, done := made[m.ID]; done {
				continue
			}
			parent, ok := made[m.Parent]
			if m.Parent != 0 && !ok {
				continue
			}
			id, _, err := r.Store.ImportMailbox(ctx, r.account, store.ImportedMailbox{Parent: parent, Name: m.Name, Role: m.Role,
				UIDValidity: m.UIDValidity, Subscribed: m.Subscribed})
			if err != nil {
				return nil, fmt.Errorf("mailbox %q: %w", m.Name, err)
			}
			made[m.ID] = id
		}
		if len(made) == before {
			return nil, fmt.Errorf("%w: mailboxes in a parent that is not there", ErrFormat)
		}
	}
	all, err := r.Store.Mailboxes(ctx, r.account)
	if err != nil {
		return nil, err
	}
	kept := map[uint64]bool{}
	for _, id := range made {
		kept[id] = true
	}
	for _, m := range all {
		if !kept[m.ID] {
			if err := r.Store.DestroyMailbox(ctx, r.account, m.ID, false); err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("mailbox %q: %w", m.Name, err)
			}
		}
	}
	return made, nil
}

// entry is a message in one of its mailboxes. A message that is in more than one comes back as a
// message in each.
type entry struct {
	mailbox uint64
	uid     uint32
	m       *message
}

// messages adds the messages, per mailbox in the order of their UIDs, and tells how many.
func (r *restorer) messages(ctx context.Context, list []message, mailboxes map[uint64]uint64) (int, error) {
	var entries []entry
	for i := range list {
		for _, place := range list[i].Mailboxes {
			mailbox, ok := mailboxes[place.ID]
			if !ok {
				return 0, fmt.Errorf("%w: a message in mailbox %d, which is not there", ErrFormat, place.ID)
			}
			entries = append(entries, entry{mailbox, place.UID, &list[i]})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.mailbox, b.mailbox), cmp.Compare(a.uid, b.uid))
	})
	added := len(entries)
	for len(entries) > 0 {
		took, err := r.add(ctx, entries)
		if err != nil {
			return 0, err
		}
		entries = entries[took:]
	}
	return added, nil
}

// add adds the first entries of a list, all of one mailbox, and tells how many.
func (r *restorer) add(ctx context.Context, entries []entry) (int, error) {
	var (
		batch []store.NewMessage
		size  int64
	)
	defer func() {
		for _, n := range batch {
			n.Content.Close()
		}
	}()
	for _, e := range entries {
		if len(batch) > 0 && (e.mailbox != entries[0].mailbox || len(batch) >= restoreBatch || size+e.m.Size > restoreBatchBytes) {
			break
		}
		flags, err := namesToFlags(e.m.Flags)
		if err != nil {
			return 0, err
		}
		content, err := r.content(e.m)
		if err != nil {
			return 0, err
		}
		batch = append(batch, store.NewMessage{Content: content, Mailboxes: []uint64{e.mailbox}, ReceivedAt: e.m.ReceivedAt,
			Flags: flags, Keywords: e.m.Keywords, UID: e.uid})
		size += e.m.Size
	}
	if _, err := r.Store.AddMessages(ctx, r.account, batch); err != nil {
		return 0, err
	}
	return len(batch), nil
}

// content reads the bytes of a message from its pack.
func (r *restorer) content(m *message) (*blob.Spool, error) {
	seg, ok := r.open[m.packed.pack]
	if !ok {
		var err error
		if seg, err = segment.Open(r.packs.files[m.packed.pack]); err != nil {
			return nil, err
		}
		r.open[m.packed.pack] = seg
	}
	f, _, err := seg.Open(m.packed.offset)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", m.id, err)
	}
	defer f.Close()
	spool := r.Spooler.New(m.Size)
	// Fill reads a large message twice at the same time: each time from its own start.
	if err := spool.Fill(m.Size, func(w io.Writer) error {
		_, err := io.Copy(w, io.NewSectionReader(f, 0, m.Size))
		return err
	}); err != nil {
		spool.Close()
		return nil, fmt.Errorf("blob %s: %w", m.id, err)
	}
	if ref, err := spool.Ref(); err != nil || ref.ID != m.id {
		spool.Close()
		return nil, fmt.Errorf("blob %s: %w", m.id, errors.Join(err, blob.ErrCorrupt))
	}
	return spool, nil
}

// settings puts back what the account has besides its mailboxes and messages. What this server
// does not take is said in Out, and left out.
func (r *restorer) settings(ctx context.Context, about Account, mine map[address.Address]bool) error {
	for _, sc := range about.SieveScripts {
		id, err := r.Store.AddSieveScript(ctx, r.account, sc.Name, []byte(sc.Content))
		if err == nil && sc.Active {
			err = r.Store.ActivateSieveScript(ctx, r.account, id)
		}
		if err != nil {
			fmt.Fprintf(r.Out, "Sieve script %q is left out: %v\n", sc.Name, err)
		}
	}
	// A new account and its addresses come with identities of their own; the backup has those that
	// the account had.
	made, err := r.Store.Identities(ctx, r.account)
	if err != nil {
		return err
	}
	for _, i := range made {
		if err := r.Store.DestroyIdentity(ctx, r.account, i.ID); err != nil {
			return err
		}
	}
	for _, i := range about.Identities {
		if _, err := r.Store.AddIdentity(ctx, r.account, store.Identity{Name: i.Name, Email: i.Email, ReplyTo: i.ReplyTo, Bcc: i.Bcc,
			TextSignature: i.TextSignature, HTMLSignature: i.HTMLSignature}); err != nil {
			fmt.Fprintf(r.Out, "identity %s is left out: %v\n", i.Email, err)
		}
	}
	if v := about.Vacation; v != nil {
		vacation := store.Vacation{Enabled: v.Enabled, Subject: v.Subject, Text: v.TextBody, HTML: v.HTMLBody}
		if v.From != nil {
			vacation.From = *v.From
		}
		if v.To != nil {
			vacation.To = *v.To
		}
		if err := r.Store.SetVacation(ctx, r.account, vacation); err != nil {
			return err
		}
	}
	for _, f := range about.Forwards {
		a, err := address.Parse(f.Address)
		if err != nil || !mine[a] {
			fmt.Fprintf(r.Out, "forwards of %s are left out: the address is not of this account\n", f.Address)
			continue
		}
		var to []address.Address
		for _, t := range f.To {
			parsed, err := address.Parse(t)
			if err != nil {
				return fmt.Errorf("%w: forward to %q: %v", ErrFormat, t, err)
			}
			to = append(to, parsed)
		}
		keep := f.KeepCopy
		if err := r.Store.SetForwards(ctx, a, to, &keep); err != nil {
			fmt.Fprintf(r.Out, "forwards of %s are left out: %v\n", a, err)
		}
	}
	for _, k := range about.OpenPGPKeys {
		a, err := address.Parse(k.Address)
		if err != nil || !mine[a] {
			fmt.Fprintf(r.Out, "the OpenPGP key of %s is left out: the address is not of this account\n", k.Address)
			continue
		}
		key, err := openpgp.ReadKey(k.Key, a)
		if err == nil {
			err = r.Store.SetOpenPGPKey(ctx, r.account, a, key)
		}
		if err != nil {
			fmt.Fprintf(r.Out, "the OpenPGP key of %s is left out: %v\n", a, err)
		}
	}
	return nil
}
