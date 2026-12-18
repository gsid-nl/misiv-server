// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/maildir"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// The mail of an account in the formats that almost every mail program and server reads: maildir
// as Dovecot keeps it, and mbox. Neither has all that a backup has; they are for people and tools
// that want the mail itself. See docs/mailstore.md.

// exported is a mailbox of an account with its path of names.
type exported struct {
	store.Mailbox
	path []string
}

// exportMailboxes gives the mailboxes of an account with their paths, a parent before what is in
// it.
func exportMailboxes(ctx context.Context, s *store.Store, account uint64) ([]exported, error) {
	list, err := s.Mailboxes(ctx, account)
	if err != nil {
		return nil, err
	}
	byID := map[uint64]store.Mailbox{}
	for _, m := range list {
		byID[m.ID] = m
	}
	var out []exported
	for _, m := range list {
		path := []string{m.Name}
		for at := m.Parent; at != 0 && len(path) <= len(list); at = byID[at].Parent {
			path = append([]string{byID[at].Name}, path...)
		}
		if m.Role == store.RoleInbox {
			path = []string{"INBOX"}
		}
		out = append(out, exported{m, path})
	}
	return out, nil
}

// eachMessage calls do for the messages of a mailbox in the order of their UIDs, those with
// \Deleted as well, with their bytes.
func eachMessage(ctx context.Context, s *store.Store, account, mailbox uint64, do func(m store.MailboxMessage, content io.Reader) error) error {
	for _, deleted := range []bool{false, true} {
		for from := uint32(1); ; {
			list, err := s.MailboxMessages(ctx, account, mailbox, uidset.Set{{First: from, Last: math.MaxUint32}}, deleted, store.WithMessage, 1000)
			if err != nil {
				return err
			}
			ids := make([]blob.ID, len(list))
			for i := range list {
				ids[i] = list[i].Blob.ID
			}
			blobs := s.OpenBlobs(ids)
			for _, m := range list {
				f, err := blobs.Open(ctx, m.Blob.ID)
				if err != nil {
					blobs.Close()
					return fmt.Errorf("message %d: %w", m.UID, err)
				}
				err = do(m, f)
				f.Close()
				if err != nil {
					blobs.Close()
					return err
				}
			}
			blobs.Close()
			if len(list) < 1000 {
				break
			}
			from = list[len(list)-1].UID + 1
		}
	}
	return nil
}

// ExportMaildir writes the mail of an account in dir as Dovecot keeps it, which import:maildir
// reads back: a maildir with a folder per mailbox, the flags and up to 26 keywords in the names of
// the files, dovecot-uidlist with the UIDs, dovecot-keywords and subscriptions, and the Sieve
// scripts in sieve/ with .dovecot.sieve pointing to the active one. dir must not have a maildir
// yet.
func ExportMaildir(ctx context.Context, o Options, a address.Address, dir string) (Stats, error) {
	var stats Stats
	account, err := o.Store.Account(ctx, a)
	if err != nil {
		return stats, err
	}
	if _, err := os.Stat(filepath.Join(dir, "cur")); err == nil {
		return stats, fmt.Errorf("%s has a maildir already", dir)
	}
	mailboxes, err := exportMailboxes(ctx, o.Store, account.ID)
	if err != nil {
		return stats, err
	}
	host, _ := os.Hostname()
	var subscribed [][]string
	unique := uint64(0)
	for _, m := range mailboxes {
		folder := maildir.FolderDir(dir, m.path)
		if err := maildir.MakeFolder(folder, m.Role == store.RoleInbox); err != nil {
			return stats, err
		}
		if m.IsSubscribed {
			subscribed = append(subscribed, m.path)
		}
		list := maildir.UIDList{UIDValidity: m.UIDValidity, UIDNext: m.UIDNext, GUID: maildir.NewGUID()}
		var keywords [26]string
		if err := eachMessage(ctx, o.Store, account.ID, m.ID, func(msg store.MailboxMessage, content io.Reader) error {
			unique++
			base := maildir.Base(msg.ReceivedAt, unique, host, msg.Blob.Size, msg.Blob.Size)
			name := filepath.Join(folder, "cur", maildir.FileName(base, letters(msg, &keywords)))
			if err := writeNew(name, content); err != nil {
				return err
			}
			if err := os.Chtimes(name, msg.ReceivedAt, msg.ReceivedAt); err != nil {
				return err
			}
			list.Entries = append(list.Entries, maildir.UIDEntry{UID: msg.UID, Base: base})
			stats.Messages++
			stats.Bytes += msg.Blob.Size
			return nil
		}); err != nil {
			return stats, fmt.Errorf("%s: %w", strings.Join(m.path, "/"), err)
		}
		if err := maildir.WriteUIDList(folder, list); err != nil {
			return stats, err
		}
		if keywords != [26]string{} {
			if err := maildir.WriteKeywords(folder, keywords); err != nil {
				return stats, err
			}
		}
	}
	if err := maildir.WriteSubscriptions(dir, subscribed); err != nil {
		return stats, err
	}
	if err := exportSieve(ctx, o.Store, account.ID, dir); err != nil {
		return stats, err
	}
	return stats, syncAll(dir)
}

// letters gives the letters of the flags and keywords of a message in a maildir, and gives new
// keywords the next free letter: there are 26.
func letters(m store.MailboxMessage, keywords *[26]string) string {
	var b strings.Builder
	for _, f := range []struct {
		flag   store.Flags
		letter byte
	}{{store.Draft, 'D'}, {store.Flagged, 'F'}, {store.Answered, 'R'}, {store.Seen, 'S'}} {
		if m.Flags&f.flag != 0 {
			b.WriteByte(f.letter)
		}
	}
	if m.Deleted {
		b.WriteByte('T')
	}
	for _, keyword := range m.Keywords {
		for i := range keywords {
			if keywords[i] == "" {
				keywords[i] = keyword
			}
			if keywords[i] == keyword {
				b.WriteByte('a' + byte(i))
				break
			}
		}
	}
	return b.String()
}

// exportSieve writes the Sieve scripts as Pigeonhole keeps them, as import:sieve reads them.
func exportSieve(ctx context.Context, s *store.Store, account uint64, dir string) error {
	scripts, err := s.SieveScripts(ctx, account)
	if err != nil || len(scripts) == 0 {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "sieve"), 0o700); err != nil {
		return err
	}
	for _, sc := range scripts {
		full, err := s.SieveScript(ctx, account, sc.ID)
		if err != nil {
			return err
		}
		name := filepath.Join("sieve", strings.ReplaceAll(full.Name, "/", "_")+".sieve")
		if err := os.WriteFile(filepath.Join(dir, name), full.Content, 0o600); err != nil {
			return err
		}
		if full.Active {
			if err := os.Symlink(name, filepath.Join(dir, ".dovecot.sieve")); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExportMbox writes the mail of an account in dir as mbox of the mboxrd kind (RFC 4155): a file per
// mailbox, INBOX.mbox and for instance Projects/2026.mbox, with the flags in the headers Status,
// X-Status and X-Keywords, as Thunderbird and mutt read them. Lines end in LF. import:mbox reads it
// back, without the UIDs.
func ExportMbox(ctx context.Context, o Options, a address.Address, dir string) (Stats, error) {
	var stats Stats
	account, err := o.Store.Account(ctx, a)
	if err != nil {
		return stats, err
	}
	mailboxes, err := exportMailboxes(ctx, o.Store, account.ID)
	if err != nil {
		return stats, err
	}
	for _, m := range mailboxes {
		parts := []string{dir}
		for _, p := range m.path {
			parts = append(parts, fileName(p))
		}
		name := filepath.Join(parts...) + ".mbox"
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return stats, err
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return stats, err
		}
		w := bufio.NewWriterSize(f, 256<<10)
		err = eachMessage(ctx, o.Store, account.ID, m.ID, func(msg store.MailboxMessage, content io.Reader) error {
			stats.Messages++
			stats.Bytes += msg.Blob.Size
			return writeMbox(w, msg, content)
		})
		if err == nil {
			err = w.Flush()
		}
		if err := errors.Join(err, f.Close()); err != nil {
			return stats, fmt.Errorf("%s: %w", name, err)
		}
	}
	return stats, syncAll(dir)
}

// writeMbox writes one message of an mbox: the From line, the headers without those that carry
// flags, the flags, and the rest, with LF and the From lines quoted.
func writeMbox(w *bufio.Writer, m store.MailboxMessage, content io.Reader) error {
	fmt.Fprintf(w, "From MAILER-DAEMON %s\n", m.ReceivedAt.UTC().Format("Mon Jan _2 15:04:05 2006"))
	r := bufio.NewReaderSize(content, 64<<10)
	inHeader, skipping, midLine := true, false, false
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) || midLine {
			// A very long line, in parts: only its start can be a header or a From line.
			if !midLine && !skipping {
				if from := bytes.TrimLeft(line, ">"); bytes.HasPrefix(from, []byte("From ")) {
					w.WriteByte('>')
				}
			}
			midLine = errors.Is(err, bufio.ErrBufferFull)
			if !skipping {
				if !midLine {
					line = append(bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), '\n')
				}
				w.Write(line)
			}
			if midLine || err == nil {
				continue
			}
			break
		}
		if len(line) == 0 && err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if inHeader {
			if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
				if skipping {
					continue
				}
			} else {
				skipping = false
				name, _, _ := bytes.Cut(line, []byte(":"))
				switch strings.ToLower(string(name)) {
				case "status", "x-status", "x-keywords":
					skipping = true
					continue
				}
			}
			if len(line) == 0 {
				inHeader = false
				writeFlags(w, m)
			}
		}
		if from := bytes.TrimLeft(line, ">"); bytes.HasPrefix(from, []byte("From ")) {
			w.WriteByte('>')
		}
		w.Write(line)
		w.WriteByte('\n')
		if err != nil {
			break
		}
	}
	if inHeader {
		// A message without a body.
		writeFlags(w, m)
		w.WriteByte('\n')
	}
	return w.WriteByte('\n')
}

func writeFlags(w *bufio.Writer, m store.MailboxMessage) {
	status := "O"
	if m.Flags&store.Seen != 0 {
		status = "RO"
	}
	fmt.Fprintf(w, "Status: %s\n", status)
	var x strings.Builder
	for _, f := range []struct {
		flag   store.Flags
		letter byte
	}{{store.Answered, 'A'}, {store.Flagged, 'F'}, {store.Draft, 'T'}} {
		if m.Flags&f.flag != 0 {
			x.WriteByte(f.letter)
		}
	}
	if m.Deleted {
		x.WriteByte('D')
	}
	if x.Len() > 0 {
		fmt.Fprintf(w, "X-Status: %s\n", x.String())
	}
	if len(m.Keywords) > 0 {
		fmt.Fprintf(w, "X-Keywords: %s\n", strings.Join(m.Keywords, " "))
	}
}

// fileName gives a name of a mailbox that is safe as the name of a file.
func fileName(name string) string {
	name = strings.ReplaceAll(name, "/", "_")
	if name == "." || name == ".." || name == "" {
		name = strings.Repeat("_", max(len(name), 1))
	}
	return name
}

// writeNew writes a file that is not there yet.
func writeNew(name string, content io.Reader) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, content)
	return errors.Join(err, f.Close())
}

// syncAll makes all that was written in the file system of dir safe, at once instead of a sync per
// file.
func syncAll(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return unix.Syncfs(int(d.Fd()))
}
