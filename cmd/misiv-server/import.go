// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/diskorder"
	"github.com/gsid-nl/misiv-server/internal/maildir"
	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// roleNames are the names that the folders with a role have in other mail servers and mail
// programs. When there are two, the one that comes first here gets the role.
var roleNames = []struct {
	role  string
	names []string
}{
	{store.RoleDrafts, []string{"Drafts", "Concepten", "Entwürfe", "Brouillons"}},
	{store.RoleSent, []string{"Sent", "Sent Messages", "Sent Items", "Sent Mail", "Verzonden", "Verzonden items", "Gesendet", "Envoyés"}},
	{store.RoleArchive, []string{"Archive", "Archives", "Archief", "Archiv"}},
	{store.RoleJunk, []string{"Junk", "Spam", "Junk E-mail", "Junk Mail", "Ongewenste e-mail", "Ongewenst"}},
	{store.RoleTrash, []string{"Trash", "Deleted Messages", "Deleted Items", "Prullenbak", "Verwijderde items", "Papierkorb", "Corbeille"}},
}

// roles gives the folders at the top level that get a role, by their names.
func roles(folders []maildir.Folder) map[string]string {
	given := map[string]string{"INBOX": store.RoleInbox}
	for _, r := range roleNames {
	names:
		for _, name := range r.names {
			for _, f := range folders {
				if len(f.Path) == 1 && strings.EqualFold(f.Path[0], name) {
					given[f.Path[0]] = r.role
					break names
				}
			}
		}
	}
	return given
}

// importBatch is how many messages go in at once at most.
const importBatch = 100

// importer copies the mail of a maildir into an account.
type importer struct {
	store   *store.Store
	spooler *blob.Spooler
	account uint64
	out     io.Writer
	// inPlace: the files stay where they are, and the blobs are links to them.
	inPlace bool
	// written: in place, the server wrote in the maildir already.
	written bool
}

// importMaildir copies the folders and messages of a maildir into an account. Run again, it adds
// what is new there, changes the flags that changed and removes what is gone, until the account
// is used here: see the usage of import:maildir. In place, the maildir stays the one of the
// account, and its files are the blobs.
func importMaildir(ctx context.Context, s *store.Store, spooler *blob.Spooler, addr, dir string, inPlace bool, out io.Writer) error {
	err := importMaildirAs(ctx, s, spooler, addr, dir, inPlace, out)
	if inPlace && errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: in place, the files must belong to the user of the server, as Linux only lets a user link files of its own", err)
	}
	if inPlace && errors.Is(err, syscall.EXDEV) {
		return fmt.Errorf("%w: in place, the maildir must be on the file system of MISIV_DATA_DIR", err)
	}
	return readable(err)
}

// readable says what to do about a file that this process may not read: as root it is the user
// of the server by now.
func readable(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		name := "misiv-server"
		if u, uerr := user.Current(); uerr == nil {
			name = u.Username
		}
		return fmt.Errorf("%w: the user %s must be able to read the files, such as when they are copied with rsync --chown=%s:", err, name, name)
	}
	return err
}

func importMaildirAs(ctx context.Context, s *store.Store, spooler *blob.Spooler, addr, dir string, inPlace bool, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	account, err := s.FindAccount(ctx, a)
	if err != nil {
		return fmt.Errorf("account %s: %w", a, err)
	}
	if inPlace {
		if dir, err = filepath.Abs(dir); err != nil {
			return err
		}
	}
	folders, err := maildir.Folders(dir)
	if err != nil {
		return err
	}
	if inPlace {
		if err := s.SetMaildir(ctx, account, dir); err != nil {
			return err
		}
	}
	im := importer{store: s, spooler: spooler, account: account, out: out, inPlace: inPlace}
	if inPlace {
		if im.written, err = s.MaildirWritten(ctx, account); err != nil {
			return err
		}
	}
	given := roles(folders)
	mailboxes := map[string]uint64{}
	var failed []string
	for _, f := range folders {
		parent, err := im.parent(ctx, f.Path, mailboxes)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
		role := ""
		if len(f.Path) == 1 {
			role = given[f.Path[0]]
		}
		uidvalidity := f.UIDValidity
		if uidvalidity == 0 {
			// Neither Dovecot nor Courier had it: once, with new UIDs.
			uidvalidity = uint32(time.Now().Unix())
		}
		name := f.Path[len(f.Path)-1]
		if role == store.RoleInbox {
			name = "Inbox"
		}
		mailbox, uidnext, err := s.ImportMailbox(ctx, account, store.ImportedMailbox{Parent: parent, Name: name, Role: role,
			UIDValidity: uidvalidity, Subscribed: f.Subscribed})
		if f.UIDValidity == 0 && (errors.Is(err, store.ErrUIDValidity) || err == nil && uidnext > 1) {
			fmt.Fprintf(out, "%s: skipped: imported before, and without the UIDs of Dovecot or Courier it is not known what is new\n", f.Name())
			continue
		}
		if errors.Is(err, store.ErrUIDValidity) {
			fmt.Fprintf(out, "%s: skipped: %v. Did the account get mail here, or Dovecot start the folder again?\n", f.Name(), err)
			failed = append(failed, f.Name())
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
		if inPlace {
			// Where the folder is, which can be another directory than its name gives, such as
			// with a space at the end of a name: the server renames it then.
			rel, err := filepath.Rel(dir, f.Dir)
			if err != nil {
				return err
			}
			if rel == "." {
				rel = ""
			}
			if err := s.SetMaildirFolder(ctx, account, mailbox, rel, false); err != nil {
				return err
			}
		}
		mailboxes[strings.Join(f.Path, "/")] = mailbox
		if err := im.folder(ctx, f, mailbox, uidvalidity, uidnext); err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	if err := learnFromJunk(ctx, s, account, out); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d folders were skipped: %s", len(failed), strings.Join(failed, ", "))
	}
	return nil
}

// junkLessons is how many messages in Junk the spam filter of an account learns from at most when
// they came from elsewhere: the newest.
const junkLessons = 500

// learnFromJunk has the spam filter of the account learn from the spam that is in its Junk mailbox.
func learnFromJunk(ctx context.Context, s *store.Store, account uint64, out io.Writer) error {
	n, err := s.LearnFromJunk(ctx, account, junkLessons)
	if err != nil {
		return fmt.Errorf("learning from Junk: %w", err)
	}
	switch {
	case n == 1:
		fmt.Fprintln(out, "Junk: the spam filter learns from 1 message, and from mail that was read elsewhere, in the background")
	case n > 1:
		fmt.Fprintf(out, "Junk: the spam filter learns from %d messages, and from mail that was read elsewhere, in the background\n", n)
	}
	return nil
}

// parent gives the mailbox that a folder goes in, and makes the ones that are not there: Dovecot
// can have a folder in another that does not exist itself.
func (im *importer) parent(ctx context.Context, path []string, mailboxes map[string]uint64) (uint64, error) {
	var parent uint64
	for i := 1; i < len(path); i++ {
		key := strings.Join(path[:i], "/")
		if id, ok := mailboxes[key]; ok {
			parent = id
			continue
		}
		id, err := im.store.MailboxByName(ctx, im.account, parent, path[i-1])
		if errors.Is(err, store.ErrNotFound) {
			id, err = im.store.AddMailbox(ctx, im.account, store.NewMailbox{Parent: parent, Name: path[i-1]})
		}
		if err != nil {
			return 0, err
		}
		mailboxes[key], parent = id, id
	}
	return parent, nil
}

// state is what a message has besides its bytes.
type state struct {
	flags    store.Flags
	keywords string
	deleted  bool
}

func stateOf(m maildir.Message) state {
	var s state
	var keywords []string
	for letter, flag := range map[byte]store.Flags{'S': store.Seen, 'R': store.Answered, 'F': store.Flagged, 'D': store.Draft} {
		if m.Has(letter) {
			s.flags |= flag
		}
	}
	if m.Has('P') {
		keywords = append(keywords, "$forwarded")
	}
	for _, k := range m.Keywords {
		if validKeyword(k) {
			keywords = append(keywords, strings.ToLower(k))
		}
	}
	slices.Sort(keywords)
	s.keywords = strings.Join(slices.Compact(keywords), " ")
	// The store keeps at most 1024 characters of them.
	for len(s.keywords) > 1000 {
		s.keywords = s.keywords[:strings.LastIndexByte(s.keywords, ' ')]
	}
	s.deleted = m.Has('T')
	return s
}

// validKeyword tells whether IMAP can have a keyword.
func validKeyword(k string) bool {
	return k != "" && !strings.ContainsFunc(k, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`(){]%*"\`, r) })
}

func (s state) words() []string {
	if s.keywords == "" {
		return nil
	}
	return strings.Split(s.keywords, " ")
}

// folder copies the messages of a folder.
func (im *importer) folder(ctx context.Context, f maildir.Folder, mailbox uint64, uidvalidity, uidnext uint32) error {
	messages, err := f.Messages()
	if err != nil {
		return err
	}
	have, err := im.messages(ctx, mailbox)
	if err != nil {
		return err
	}
	var (
		adding         []maildir.Message
		changes        = map[state]uidset.Set{}
		there          uidset.Set
		waiting, added int
		given          []maildir.UIDEntry
	)
	for _, m := range messages {
		switch {
		case m.UID == 0 && f.UIDValidity != 0 && !im.inPlace:
			// In place this server gives out the UIDs of the folder from now on.
			waiting++
		case m.UID == 0 || m.UID >= uidnext:
			adding = append(adding, m)
		default:
			there.Add(m.UID)
			if old, ok := have[m.UID]; ok {
				if now := stateOf(m); now != old {
					set := changes[now]
					set.Add(m.UID)
					changes[now] = set
				}
			}
		}
	}
	for len(adding) > 0 {
		took, n, uids, err := im.add(ctx, mailbox, adding[:min(len(adding), importBatch)])
		if err != nil {
			return err
		}
		added += n
		adding = adding[took:]
		given = append(given, uids...)
	}
	if len(given) > 0 {
		// The maildir has the UIDs this server gave, so that it knows the files.
		list, err := maildir.ReadUIDList(f.Dir)
		if err != nil {
			return err
		}
		if list.UIDValidity != uidvalidity {
			list = maildir.UIDList{UIDValidity: uidvalidity, GUID: maildir.NewGUID()}
		}
		list.Entries = append(list.Entries, given...)
		for _, e := range given {
			list.UIDNext = max(list.UIDNext, e.UID+1)
		}
		if err := maildir.WriteUIDList(f.Dir, list); err != nil {
			return err
		}
	}
	changed := 0
	for s, uids := range changes {
		if _, err := im.store.ChangeMailboxFlags(ctx, im.account, mailbox, uids,
			store.MailboxFlags{FlagChange: store.FlagChange{Add: s.flags, AddKeywords: s.words()}, Replace: true, AddDeleted: s.deleted}); err != nil {
			return err
		}
		changed += uids.Len()
	}
	// What is gone there since an import before, as long as Dovecot gave out its UIDs. In place,
	// once the server wrote in the maildir, only what the list of the maildir has: the server can
	// be about to put a new message there. Before that, Dovecot took out of the list what it
	// expunged or moved.
	var listed map[uint32]bool
	if im.written {
		list, err := maildir.ReadUIDList(f.Dir)
		if err != nil {
			return err
		}
		listed = map[uint32]bool{}
		for _, e := range list.Entries {
			listed[e.UID] = true
		}
	}
	var gone uidset.Set
	for uid := range have {
		if f.UIDValidity != 0 && uid < f.UIDNext && !there.Has(uid) && (listed == nil || listed[uid]) {
			gone.Add(uid)
		}
	}
	if len(gone) > 0 {
		if _, err := im.store.ChangeMailboxFlags(ctx, im.account, mailbox, gone, store.MailboxFlags{AddDeleted: true}); err != nil {
			return err
		}
		if _, _, err := im.store.Expunge(ctx, im.account, mailbox, gone); err != nil {
			return err
		}
	}
	if f.UIDNext > 0 {
		if err := im.store.RaiseUIDNext(ctx, im.account, mailbox, f.UIDNext); err != nil {
			return err
		}
	}
	fmt.Fprintf(im.out, "%s: %d added, %d changed, %d removed", f.Name(), added, changed, gone.Len())
	if waiting > 0 {
		fmt.Fprintf(im.out, ", %d without a UID yet (open the folder in Dovecot, such as with doveadm mailbox status, and import again)", waiting)
	}
	fmt.Fprintln(im.out)
	return nil
}

// messages gives the state of every message that a mailbox has, by UID.
func (im *importer) messages(ctx context.Context, mailbox uint64) (map[uint32]state, error) {
	have := map[uint32]state{}
	for _, deleted := range []bool{false, true} {
		from := uint32(1)
		for {
			list, err := im.store.MailboxMessages(ctx, im.account, mailbox, uidset.Set{{First: from, Last: ^uint32(0)}}, deleted, store.FlagsOnly, 10_000)
			if err != nil {
				return nil, err
			}
			for _, m := range list {
				have[m.UID] = state{flags: m.Flags, keywords: strings.Join(m.Keywords, " "), deleted: deleted}
				from = m.UID + 1
			}
			if len(list) < 10_000 {
				break
			}
		}
	}
	return have, nil
}

// importLimit is how large a message can be: the other server took it in.
var importLimit int64 = 2 << 30

// add adds the first messages of a list, up to 64 MB of them, which it reads in the order of
// their places on the disk. It tells how many of the list it took, and how many of those it
// added: a file can be gone meanwhile. In place, given are the UIDs this server gave to files
// that had none.
func (im *importer) add(ctx context.Context, mailbox uint64, list []maildir.Message) (took, added int, given []maildir.UIDEntry, err error) {
	var (
		batch   []store.NewMessage
		deleted []int
	)
	defer func() {
		for _, m := range batch {
			m.Content.Close()
		}
	}()
	names := make([]string, len(list))
	for i, m := range list {
		names[i] = m.File
	}
	files := diskorder.Read(names, 64<<20)
	for i, m := range list[:len(files)] {
		took++
		content := im.spooler.New(importLimit)
		file, read := m.File, files[i]
		fill := func(w io.Writer) error { return copyCRLF(w, file) }
		switch {
		case read.Err != nil:
			fill = func(io.Writer) error { return read.Err }
		case read.Data != nil:
			fill = func(w io.Writer) error { return writeCRLF(w, bytes.NewReader(read.Data)) }
		}
		if err := content.Fill(m.Size, fill); err != nil {
			content.Close()
			if errors.Is(err, os.ErrNotExist) {
				// Moved or removed while this ran: the next import sees where it went.
				fmt.Fprintf(im.out, "%s is gone\n", file)
				continue
			}
			if errors.Is(err, blob.ErrTooLarge) {
				// Such as a video of 2.6 GB that no server took: the file stays where it is.
				fmt.Fprintf(im.out, "%s: skipped: more than the %d GB a message can be\n", file, importLimit>>30)
				continue
			}
			return 0, 0, nil, fmt.Errorf("%s: %w", file, err)
		}
		s := stateOf(m)
		if s.deleted {
			deleted = append(deleted, len(batch))
		}
		n := store.NewMessage{Content: content, Mailboxes: []uint64{mailbox}, ReceivedAt: m.Received,
			Flags: s.flags, Keywords: s.words(), UID: m.UID}
		if im.inPlace {
			n.File = file
		}
		batch = append(batch, n)
	}
	if len(batch) == 0 {
		return took, 0, nil, nil
	}
	done, err := im.store.AddMessages(ctx, im.account, batch)
	if err != nil {
		return 0, 0, nil, err
	}
	// Trashed and not expunged yet: \Deleted, which AddMessages does not give.
	var uids uidset.Set
	for _, i := range deleted {
		uids.Add(done[i].UID)
	}
	if len(uids) > 0 {
		if _, err := im.store.ChangeMailboxFlags(ctx, im.account, mailbox, uids, store.MailboxFlags{AddDeleted: true}); err != nil {
			return 0, 0, nil, err
		}
	}
	if im.inPlace {
		for i, n := range batch {
			if n.UID == 0 {
				base, _, _ := strings.Cut(filepath.Base(n.File), ":")
				given = append(given, maildir.UIDEntry{UID: done[i].UID, Base: base})
			}
		}
	}
	return took, len(done), given, nil
}

// copyCRLF copies a file with every line ending in CRLF, as IMAP gives it: a maildir has LF.
func copyCRLF(w io.Writer, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeCRLF(w, f)
}

// writeCRLF copies what it reads with every line ending in CRLF.
func writeCRLF(w io.Writer, from io.Reader) error {
	r := bufio.NewReaderSize(from, 64<<10)
	out := bufio.NewWriterSize(w, 64<<10)
	last := byte(0)
	for {
		b, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			return out.Flush()
		}
		if err != nil {
			return err
		}
		if b == '\n' && last != '\r' {
			out.WriteByte('\r')
		}
		out.WriteByte(b)
		last = b
	}
}

// importSieve copies the Sieve scripts in a folder (every file NAME.sieve) into an account, and
// makes the one active that the link .dovecot.sieve or dovecot.sieve points to, in the folder or
// the one above it, as Pigeonhole of Dovecot has them. A script that this server cannot run is
// skipped, and said.
func importSieve(ctx context.Context, s *store.Store, addr, dir string, out io.Writer) error {
	return readable(importSieveAs(ctx, s, addr, dir, out))
}

func importSieveAs(ctx context.Context, s *store.Store, addr, dir string, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	account, err := s.FindAccount(ctx, a)
	if err != nil {
		return fmt.Errorf("account %s: %w", a, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	active := ""
	for _, link := range []string{filepath.Join(dir, ".dovecot.sieve"), filepath.Join(dir, "dovecot.sieve"),
		filepath.Join(dir, "..", ".dovecot.sieve"), filepath.Join(dir, "..", "dovecot.sieve")} {
		if target, err := filepath.EvalSymlinks(link); err == nil {
			active = target
			break
		}
	}
	var activeID uint64
	skipped := 0
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".sieve")
		if !ok || name == "" || strings.HasPrefix(name, ".") || !entry.Type().IsRegular() {
			continue
		}
		file := filepath.Join(dir, entry.Name())
		content, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if _, err := sieve.Compile(string(content), nil); err != nil {
			fmt.Fprintf(out, "%s: skipped: %v\n", name, err)
			skipped++
			continue
		}
		id, err := s.AddSieveScript(ctx, account, name, content)
		if errors.Is(err, store.ErrExists) {
			// From an import before.
			var old store.SieveScript
			if old, err = s.SieveScriptNamed(ctx, account, name); err == nil {
				id = old.ID
				err = s.UpdateSieveScript(ctx, account, id, "", content)
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if same, _ := filepath.EvalSymlinks(file); active != "" && same == active {
			activeID = id
		}
		fmt.Fprintf(out, "%s: imported\n", name)
	}
	if activeID != 0 {
		if err := s.ActivateSieveScript(ctx, account, activeID); err != nil {
			return err
		}
	}
	if skipped > 0 {
		return fmt.Errorf("%d scripts were skipped", skipped)
	}
	return nil
}
