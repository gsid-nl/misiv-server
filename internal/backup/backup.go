// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/segment"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// packMax is the size at which a pack is closed and the next one begins.
const packMax = 1 << 30

// messagesAtOnce is how many messages are read from the database at a time.
const messagesAtOnce = 1000

// Records gives the record of a blob in a segment, to copy it as it is. A blob that is not in a
// segment is blob.ErrNotFound.
type Records interface {
	Record(ctx context.Context, id blob.ID) (*segment.Segment, int64, error)
}

// Options are what Write needs.
type Options struct {
	Store *store.Store
	// Records, when the server keeps segments, so that their records are copied as they are.
	Records Records
	// WrittenBy is the name and version of the server.
	WrittenBy string
	Now       func() time.Time
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// Stats says what a backup wrote.
type Stats struct {
	Messages int
	// Blobs and Bytes are what the backup added to the packs.
	Blobs int
	Bytes int64
	// Gone are messages that were removed while the backup ran.
	Gone int
	// Broken are blobs whose bytes are not what their IDs stand for: their messages are not in
	// the backup.
	Broken []blob.ID
}

// Write writes a backup of the account of an address in dir, or adds to the backup that is
// there: see docs/backup-format.md.
func Write(ctx context.Context, o Options, a address.Address, dir string) (Stats, error) {
	var stats Stats
	account, err := o.Store.Account(ctx, a)
	if err != nil {
		return stats, err
	}
	if err := os.MkdirAll(filepath.Join(dir, packsDir), 0o700); err != nil {
		return stats, err
	}
	unlock, err := lock(dir)
	if err != nil {
		return stats, err
	}
	defer unlock()
	// What a backup that stopped halfway left.
	for _, pattern := range []string{filepath.Join(dir, "*.tmp"), filepath.Join(dir, packsDir, "*.tmp")} {
		left, _ := filepath.Glob(pattern)
		for _, name := range left {
			os.Remove(name)
		}
	}
	p, err := readPacks(dir)
	if err != nil {
		return stats, err
	}
	about, err := describe(ctx, o, account)
	if err != nil {
		return stats, err
	}

	messages, err := create(filepath.Join(dir, messagesFile))
	if err != nil {
		return stats, err
	}
	defer messages.abort()
	w := &packWriter{packs: p, now: o.now()}
	defer w.abort()
	lines := json.NewEncoder(messages.w)
	var after store.BackupMessage
	for {
		list, err := o.Store.BackupMessages(ctx, account.ID, after, messagesAtOnce)
		if err != nil {
			return stats, err
		}
		// The blobs that are not in a pack yet, read ahead in the order of their places on the disk.
		var ids []blob.ID
		for _, m := range list {
			if _, ok := p.where[m.Blob.ID]; !ok && len(m.Places) > 0 {
				ids = append(ids, m.Blob.ID)
			}
		}
		blobs := o.Store.ReadBlobs(ids)
		for _, m := range list {
			if len(m.Places) == 0 {
				continue
			}
			if _, ok := p.where[m.Blob.ID]; !ok {
				switch err := w.copy(ctx, o, blobs, m.Blob, &stats); {
				case errors.Is(err, errGone):
					stats.Gone++
					continue
				case errors.Is(err, blob.ErrCorrupt) || errors.Is(err, segment.ErrCorrupt):
					stats.Broken = append(stats.Broken, m.Blob.ID)
					continue
				case err != nil:
					blobs.Close()
					return stats, fmt.Errorf("blob %s: %w", m.Blob.ID, err)
				}
			}
			line := Message{Blob: m.Blob.ID.String(), Size: m.Blob.Size, ReceivedAt: m.ReceivedAt.UTC(), Flags: flagsToNames(m.Flags), Keywords: m.Keywords}
			for _, place := range m.Places {
				line.Mailboxes = append(line.Mailboxes, Place{ID: place.Mailbox, UID: place.UID})
			}
			if err := lines.Encode(line); err != nil {
				blobs.Close()
				return stats, err
			}
			stats.Messages++
		}
		blobs.Close()
		if len(list) < messagesAtOnce {
			break
		}
		after = list[len(list)-1]
	}
	// The pack first: what the new lists name is on the disk before they replace the old ones.
	if err := w.finish(); err != nil {
		return stats, err
	}
	accountJSON, err := create(filepath.Join(dir, accountFile))
	if err != nil {
		return stats, err
	}
	defer accountJSON.abort()
	about.WrittenAt = o.now()
	encoder := json.NewEncoder(accountJSON.w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(about); err != nil {
		return stats, err
	}
	if err := errors.Join(messages.done(), accountJSON.done()); err != nil {
		return stats, err
	}
	return stats, syncDir(dir)
}

// describe gives what account.json says of an account.
func describe(ctx context.Context, o Options, account store.Account) (Account, error) {
	about := Account{Format: Format, Version: Version, WrittenBy: o.WrittenBy, Name: account.Name, Suspended: account.Suspended,
		NoReceiving: account.NoReceiving, NoSending: account.NoSending, NoReading: account.NoReading, SendsAs: account.SendsAs,
		RecipientsPerHour: account.RecipientsPerHour, Mailboxes: []Mailbox{}}
	addresses := append([]address.Address{account.Address}, account.Aliases...)
	for i, a := range addresses {
		about.Addresses = append(about.Addresses, Address{Address: a.String(), Primary: i == 0})
	}
	if hash, ok, err := o.Store.PasswordHash(ctx, account.ID); err != nil {
		return about, err
	} else if ok {
		about.PasswordHash = &hash
	}
	if account.Quota > 0 {
		about.QuotaBytes = &account.Quota
	}

	mailboxes, err := o.Store.Mailboxes(ctx, account.ID)
	if err != nil {
		return about, err
	}
	// A parent before what is in it, so that a reader can make them in this order.
	depth := map[uint64]int{}
	parents := map[uint64]uint64{}
	for _, m := range mailboxes {
		parents[m.ID] = m.Parent
	}
	for _, m := range mailboxes {
		for at := m.ID; parents[at] != 0 && depth[m.ID] < len(mailboxes); at = parents[at] {
			depth[m.ID]++
		}
	}
	slices.SortStableFunc(mailboxes, func(a, b store.Mailbox) int { return depth[a.ID] - depth[b.ID] })
	for _, m := range mailboxes {
		about.Mailboxes = append(about.Mailboxes, Mailbox{ID: m.ID, Parent: m.Parent, Name: m.Name, Role: m.Role,
			UIDValidity: m.UIDValidity, UIDNext: m.UIDNext, Subscribed: m.IsSubscribed})
	}

	scripts, err := o.Store.SieveScripts(ctx, account.ID)
	if err != nil {
		return about, err
	}
	for _, sc := range scripts {
		full, err := o.Store.SieveScript(ctx, account.ID, sc.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return about, err
		}
		about.SieveScripts = append(about.SieveScripts, SieveScript{Name: full.Name, Active: full.Active, Content: string(full.Content)})
	}

	identities, err := o.Store.Identities(ctx, account.ID)
	if err != nil {
		return about, err
	}
	for _, i := range identities {
		about.Identities = append(about.Identities, Identity{Name: i.Name, Email: i.Email, ReplyTo: i.ReplyTo, Bcc: i.Bcc,
			TextSignature: i.TextSignature, HTMLSignature: i.HTMLSignature})
	}

	v, err := o.Store.Vacation(ctx, account.ID)
	if err != nil {
		return about, err
	}
	if v != (store.Vacation{}) {
		about.Vacation = &Vacation{Enabled: v.Enabled, Subject: v.Subject, TextBody: v.Text, HTMLBody: v.HTML}
		if !v.From.IsZero() {
			about.Vacation.From = &v.From
		}
		if !v.To.IsZero() {
			about.Vacation.To = &v.To
		}
	}

	for _, a := range addresses {
		f, err := o.Store.Forwarding(ctx, a)
		if err == nil && len(f.To) > 0 {
			forward := Forward{Address: a.String(), KeepCopy: f.Keep}
			for _, to := range f.To {
				forward.To = append(forward.To, to.String())
			}
			about.Forwards = append(about.Forwards, forward)
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return about, err
		}
		key, err := o.Store.OpenPGPKey(ctx, a)
		if err == nil {
			about.OpenPGPKeys = append(about.OpenPGPKeys, OpenPGPKey{Address: a.String(), Key: key.Content})
		} else if !errors.Is(err, store.ErrNotFound) {
			return about, err
		}
	}
	return about, nil
}

// errGone: the blob of a message was removed while the backup ran, and so was the message.
var errGone = errors.New("backup: removed meanwhile")

// packWriter writes the new packs of a backup.
type packWriter struct {
	packs *packs
	now   time.Time
	w     *segment.Writer
	n     uint64
	path  string
}

// copy adds a blob to the pack.
func (pw *packWriter) copy(ctx context.Context, o Options, blobs *store.BlobBatch, ref blob.Ref, stats *Stats) error {
	if pw.w != nil && pw.w.Size() >= packMax {
		if err := pw.finish(); err != nil {
			return err
		}
	}
	if pw.w == nil {
		pw.n = pw.packs.next
		pw.packs.next++
		pw.path = filepath.Join(pw.packs.dir, packName(pw.n)+".tmp")
		w, err := segment.Create(pw.path, segment.Info{ID: pw.n, Created: pw.now.UnixNano()})
		if err != nil {
			return err
		}
		pw.w = w
	}
	at, err := pw.copyRecord(ctx, o, ref.ID)
	if errors.Is(err, blob.ErrNotFound) {
		at, err = pw.append(ctx, blobs, ref)
	}
	if err != nil {
		return err
	}
	pw.packs.where[ref.ID] = packed{pw.n, at.Offset}
	stats.Blobs++
	stats.Bytes += at.Length
	return nil
}

// copyRecord copies the record of a blob in a segment as it is, or gives blob.ErrNotFound.
func (pw *packWriter) copyRecord(ctx context.Context, o Options, id blob.ID) (segment.Location, error) {
	if o.Records == nil {
		return segment.Location{}, blob.ErrNotFound
	}
	seg, offset, err := o.Records.Record(ctx, id)
	if err != nil {
		return segment.Location{}, err
	}
	defer seg.Close()
	at, h, err := pw.w.AppendRecord(seg, offset)
	if errors.Is(err, segment.ErrRemoved) {
		return segment.Location{}, errGone
	}
	if err == nil && h.ID != id {
		// Not this record after all; it is dead in the pack.
		return segment.Location{}, fmt.Errorf("%w: the record has blob %s", segment.ErrCorrupt, h.ID)
	}
	return at, err
}

// append reads a blob from the store and writes it as a record.
func (pw *packWriter) append(ctx context.Context, blobs *store.BlobBatch, ref blob.Ref) (segment.Location, error) {
	f, err := blobs.Open(ctx, ref.ID)
	if errors.Is(err, blob.ErrNotFound) {
		return segment.Location{}, errGone
	}
	if err != nil {
		return segment.Location{}, err
	}
	defer f.Close()
	return pw.w.Append(segment.Message, ref.ID, ref.Size, f)
}

// finish seals the pack that is being written, and gives it its name.
func (pw *packWriter) finish() error {
	if pw.w == nil {
		return nil
	}
	w := pw.w
	pw.w = nil
	if err := w.Seal(); err != nil {
		return err
	}
	if err := os.Rename(pw.path, strings.TrimSuffix(pw.path, ".tmp")); err != nil {
		return err
	}
	return syncDir(pw.packs.dir)
}

// abort removes a pack that was not finished.
func (pw *packWriter) abort() {
	if pw.w != nil {
		pw.w.Close()
		os.Remove(pw.path)
		pw.w = nil
	}
}

func packName(n uint64) string { return fmt.Sprintf("%06d.pack", n) }

// packs is what the packs of a backup have.
type packs struct {
	dir   string
	where map[blob.ID]packed
	files map[uint64]string
	next  uint64
}

// packed is where a blob is.
type packed struct {
	pack   uint64
	offset int64
}

// readPacks reads the records of the packs in a backup.
func readPacks(dir string) (*packs, error) {
	p := &packs{dir: filepath.Join(dir, packsDir), where: map[blob.ID]packed{}, files: map[uint64]string{}, next: 1}
	names, err := filepath.Glob(filepath.Join(p.dir, "*.pack"))
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		var n uint64
		if _, err := fmt.Sscanf(filepath.Base(name), "%d.pack", &n); err != nil || packName(n) != filepath.Base(name) {
			continue
		}
		p.files[n] = name
		p.next = max(p.next, n+1)
		seg, err := segment.Open(name)
		if err != nil {
			return nil, err
		}
		err = seg.Walk(func(at segment.Location, h segment.Header) error {
			if !h.Removed() {
				if _, ok := p.where[h.ID]; !ok {
					p.where[h.ID] = packed{n, at.Offset}
				}
			}
			return nil
		})
		seg.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return p, nil
}

// lock keeps another backup out of the directory while this one writes in it.
func lock(dir string) (unlock func(), err error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s: another backup writes in it", dir)
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// file is a file that replaces the one with its name once it is done.
type file struct {
	name string
	f    *os.File
	w    *bufio.Writer
}

func create(name string) (*file, error) {
	f, err := os.OpenFile(name+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &file{name: name, f: f, w: bufio.NewWriterSize(f, 256<<10)}, nil
}

// done writes what is left, syncs, and gives the file its name.
func (f *file) done() error {
	if f.f == nil {
		return errors.New("backup: done twice")
	}
	err := errors.Join(f.w.Flush(), f.f.Sync(), f.f.Close())
	f.f = nil
	if err == nil {
		err = os.Rename(f.name+".tmp", f.name)
	}
	return err
}

func (f *file) abort() {
	if f.f != nil {
		f.f.Close()
		os.Remove(f.name + ".tmp")
		f.f = nil
	}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, fs.ErrInvalid) {
		return err
	}
	return nil
}

// WriteDomain writes a backup of every account of a domain in a directory of its own in dir, named
// after its address, and domain.json. done is called after each account.
func WriteDomain(ctx context.Context, o Options, name string, dir string, done func(address.Address, Stats)) error {
	d, err := o.Store.Domain(ctx, name)
	if err != nil {
		return err
	}
	about := Domain{Format: DomainFormat, Version: Version, WrittenBy: o.WrittenBy, Domain: d.Name, CatchAll: d.CatchAll, Accounts: []string{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for after := uint64(0); ; {
		accounts, err := o.Store.Accounts(ctx, d.Name, after, 500)
		if err != nil {
			return err
		}
		for _, a := range accounts {
			stats, err := Write(ctx, o, a.Address, filepath.Join(dir, a.Address.String()))
			if err != nil {
				return fmt.Errorf("%s: %w", a.Address, err)
			}
			about.Accounts = append(about.Accounts, a.Address.String())
			done(a.Address, stats)
			after = a.ID
		}
		if len(accounts) < 500 {
			break
		}
	}
	forwards, err := o.Store.Forwards(ctx, d.Name)
	if err != nil {
		return err
	}
	for _, f := range forwards {
		if f.Account != 0 {
			continue
		}
		forward := Forward{Address: f.Address.String()}
		for _, to := range f.To {
			forward.To = append(forward.To, to.String())
		}
		about.Forwards = append(about.Forwards, forward)
	}
	out, err := create(filepath.Join(dir, domainFile))
	if err != nil {
		return err
	}
	defer out.abort()
	about.WrittenAt = o.now()
	encoder := json.NewEncoder(out.w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(about); err != nil {
		return err
	}
	if err := out.done(); err != nil {
		return err
	}
	return syncDir(dir)
}
