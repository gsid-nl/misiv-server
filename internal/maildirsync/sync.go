// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package maildirsync keeps a maildir for every account, as Dovecot keeps them, for a server
// that leaves the mail where Dovecot had it (MISIV_MAIL_STORE=maildir, see docs/mailstore.md).
// The database is what counts: the maildir follows it, a second or so behind. Every file in a
// maildir is a hard link to the file of its blob, so no message is on the disk twice.
package maildirsync

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/maildir"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Sync brings maildirs up to date.
type Sync struct {
	Store *store.Store
	Blobs *blob.Disk
	// Template is where the maildir of an account is, with %d for the domain of its address, %n
	// for the part before the @ and %u for the whole address, such as /var/vmail/%d/%n.
	Template string
	// Host goes in the names of new files.
	Host string
	Log  *slog.Logger

	mu sync.Mutex
	// whole are the accounts whose maildir was looked at in full since the start: a file can have
	// changed while the server was off.
	whole map[uint64]bool
	// failed are the accounts that failed, until when they are left alone.
	failed map[uint64]time.Time
}

// failPause is how long an account whose maildir failed is left alone.
const failPause = time.Minute

// Check tells whether maildirs by a template can share the files of the blobs: the directory
// where they start must be on the same file system, and belong to the user the server runs as,
// as Linux only lets a user link files of its own. It makes a link to be sure: under systemd every
// StateDirectory and ReadWritePaths is a mount of its own, and a link between two of those fails
// also on one file system.
func Check(blobs *blob.Disk, template string) error {
	top := top(template)
	info, err := os.Stat(top)
	if err != nil {
		return fmt.Errorf("the maildirs: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	var there syscall.Stat_t
	if err := syscall.Stat(blobs.Dir(), &there); err != nil {
		return err
	}
	if stat.Dev != there.Dev {
		return fmt.Errorf("the maildirs in %s are on another file system than the messages in %s: a maildir links their files", top, blobs.Dir())
	}
	if uid := os.Geteuid(); uid != 0 && int(stat.Uid) != uid {
		return fmt.Errorf("%s belongs to user %d, and the server runs as %d: the maildirs must be its own", top, stat.Uid, uid)
	}
	return tryLink(blobs.Dir(), top)
}

// tryLink links a file of from into to, and takes both away again.
func tryLink(from, to string) error {
	f, err := os.CreateTemp(from, ".link-check-")
	if err != nil {
		return fmt.Errorf("the maildirs: %w", err)
	}
	source := f.Name()
	f.Close()
	defer os.Remove(source)
	target := filepath.Join(to, filepath.Base(source))
	err = os.Link(source, target)
	switch {
	case errors.Is(err, syscall.EXDEV):
		return fmt.Errorf("a link from %s to %s fails (invalid cross-device link): under systemd they are two mounts. "+
			"Give misiv-server and misiv-queue a drop-in with StateDirectory= and ReadWritePaths= a directory with both in it, see docs/mailstore.md", from, to)
	case err != nil:
		return fmt.Errorf("a link from %s to %s: %w", from, to, err)
	}
	return os.Remove(target)
}

// top is the directory where the maildirs of a template start.
func top(template string) string {
	top, _, _ := strings.Cut(template, "%")
	return filepath.Dir(top + "x")
}

// Path gives the maildir of an address by the template.
func Path(template, local, domain string) string {
	return strings.NewReplacer("%d", domain, "%n", local, "%u", local+"@"+domain, "%%", "%").Replace(template)
}

// Run brings every maildir that is behind up to date. One that fails is said in the log and
// tried again the next time.
func (s *Sync) Run(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.whole == nil {
		s.whole, s.failed = map[uint64]bool{}, map[uint64]time.Time{}
	}
	if err := s.removeGone(ctx); err != nil {
		return err
	}
	after := uint64(0)
	for {
		list, err := s.Store.MaildirAccounts(ctx, after, 500)
		if err != nil {
			return err
		}
		for _, a := range list {
			after = a.ID
			if time.Now().Before(s.failed[a.ID]) {
				continue
			}
			if err := s.account(ctx, a); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				s.failed[a.ID] = time.Now().Add(failPause)
				s.Log.Error("bringing a maildir up to date failed", "account", a.ID, "path", a.Path, "error", err)
				continue
			}
			delete(s.failed, a.ID)
		}
		if len(list) < 500 {
			return nil
		}
	}
}

// removeGone removes the maildirs of accounts that were removed: only a maildir where the
// maildirs of the template are, and not one that an account that is there has now.
func (s *Sync) removeGone(ctx context.Context) error {
	list, err := s.Store.MaildirRemovals(ctx, 100)
	if err != nil {
		return err
	}
	top := top(s.Template)
	for _, r := range list {
		path := filepath.Clean(r.Path)
		inside := filepath.IsAbs(path) && strings.HasPrefix(path, top+string(filepath.Separator)) && path == r.Path
		switch {
		case r.InUse:
		case !inside:
			s.Log.Warn("the maildir of a removed account is not where the maildirs are: remove it by hand", "path", r.Path, "maildirs", top)
		case !exists(filepath.Join(path, "cur")):
			if exists(path) {
				s.Log.Warn("the maildir of a removed account is not a maildir: remove it by hand", "path", path)
			}
		default:
			if err := os.RemoveAll(path); err != nil {
				return err
			}
			s.Log.Info("the maildir of a removed account was removed", "path", path)
		}
		if err := s.Store.MaildirRemoved(ctx, r.ID); err != nil {
			return err
		}
	}
	return nil
}

// errBehind: a blob is in the database still, so not in a file that a maildir can link to.
var errBehind = errors.New("a message is not on the disk yet")

func (s *Sync) account(ctx context.Context, a store.MaildirAccount) error {
	if a.Path == "" {
		local, domain, err := s.Store.PrimaryAddress(ctx, a.ID)
		if errors.Is(err, store.ErrNotFound) {
			// Being removed, or not done yet.
			return nil
		}
		if err != nil {
			return err
		}
		a.Path = Path(s.Template, local, domain)
		if err := s.Store.SetMaildir(ctx, a.ID, a.Path); err != nil {
			return err
		}
	}
	whole := !s.whole[a.ID] || a.Synced == 0
	since := a.Synced
	if whole {
		since = 0
	}
	mailboxes, err := s.Store.Mailboxes(ctx, a.ID)
	if err != nil {
		return err
	}
	dirs, err := s.folders(ctx, a, mailboxes)
	if err != nil {
		return err
	}
	changed, err := s.Store.MaildirMessages(ctx, a.ID, since)
	if err != nil {
		return err
	}
	// Also when the whole maildir is looked at, only what the database says left goes: a file of
	// another program stays.
	gone, err := s.Store.MaildirExpunged(ctx, a.ID, a.Synced)
	if err != nil {
		return err
	}
	byMailbox := map[uint64][]store.MaildirMessage{}
	for _, m := range changed {
		byMailbox[m.Mailbox] = append(byMailbox[m.Mailbox], m)
	}
	behind := false
	for _, mb := range mailboxes {
		if !whole && len(byMailbox[mb.ID]) == 0 && len(gone[mb.ID]) == 0 {
			continue
		}
		f := folder{ctx: ctx, sync: s, dir: filepath.Join(a.Path, dirs[mb.ID]), mailbox: mb, whole: whole}
		if err := f.update(byMailbox[mb.ID], gone[mb.ID]); errors.Is(err, errBehind) {
			behind = true
		} else if err != nil {
			return fmt.Errorf("mailbox %q: %w", mb.Name, err)
		}
	}
	if err := subscriptions(a.Path, mailboxes); err != nil {
		return err
	}
	if behind {
		// The next time, when the blob is on the disk.
		return nil
	}
	s.whole[a.ID] = true
	return s.Store.MaildirSynced(ctx, a.ID, a.ModSeq)
}

// paths gives the path of each mailbox, from the top: INBOX for the inbox, as Dovecot has it.
func paths(mailboxes []store.Mailbox) map[uint64][]string {
	byID := map[uint64]store.Mailbox{}
	for _, mb := range mailboxes {
		byID[mb.ID] = mb
	}
	list := map[uint64][]string{}
	var path func(id uint64, depth int) []string
	path = func(id uint64, depth int) []string {
		if p, ok := list[id]; ok {
			return p
		}
		mb, ok := byID[id]
		if !ok || depth > len(mailboxes) {
			return nil
		}
		name := mb.Name
		if mb.Parent == 0 && mb.Role == store.RoleInbox {
			name = "INBOX"
		}
		var p []string
		if mb.Parent != 0 {
			p = slices.Clone(path(mb.Parent, depth+1))
		}
		p = append(p, name)
		list[id] = p
		return p
	}
	for _, mb := range mailboxes {
		path(mb.ID, 0)
	}
	return list
}

// folders makes, renames and removes the directories of the mailboxes, and gives the directory of
// each one in the maildir.
func (s *Sync) folders(ctx context.Context, a store.MaildirAccount, mailboxes []store.Mailbox) (map[uint64]string, error) {
	had, err := s.Store.MaildirFolders(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	if err := maildir.MakeFolder(a.Path, true); err != nil {
		return nil, err
	}
	dirs, taken, all := map[uint64]string{}, map[string]bool{}, paths(mailboxes)
	for _, mb := range mailboxes {
		path := all[mb.ID]
		dir, _ := filepath.Rel(a.Path, maildir.FolderDir(a.Path, path))
		if dir == "." {
			dir = ""
		}
		if taken[dir] {
			// "a.b" and "a_b" are one directory: the one made last gets its own.
			path = slices.Clone(path)
			path[len(path)-1] += fmt.Sprintf("_%d", mb.ID)
			dir, _ = filepath.Rel(a.Path, maildir.FolderDir(a.Path, path))
		}
		dirs[mb.ID], taken[dir] = dir, true
	}
	// Destroyed ones first, so that a new one with the same name starts empty. Their files are
	// links: the blobs keep what is still in use.
	living := map[string]bool{}
	for id, dir := range had {
		if _, ok := dirs[id]; ok {
			living[dir] = true
		}
	}
	for id, dir := range had {
		if _, ok := dirs[id]; ok {
			continue
		}
		if dir != "" && !living[dir] {
			if err := os.RemoveAll(filepath.Join(a.Path, dir)); err != nil {
				return nil, err
			}
		}
		if err := s.Store.SetMaildirFolder(ctx, a.ID, id, "", true); err != nil {
			return nil, err
		}
		delete(had, id)
	}
	// Renamed ones next, through a name of their own when another one has the new name now.
	var moving []uint64
	for _, mb := range mailboxes {
		if old, ok := had[mb.ID]; ok && old != dirs[mb.ID] && old != "" && exists(filepath.Join(a.Path, old)) {
			moving = append(moving, mb.ID)
		}
	}
	for _, id := range moving {
		between := fmt.Sprintf(".misiv-%d", id)
		if err := os.Rename(filepath.Join(a.Path, had[id]), filepath.Join(a.Path, between)); err != nil {
			return nil, err
		}
		had[id] = between
	}
	for _, id := range moving {
		to := filepath.Join(a.Path, dirs[id])
		if exists(to) {
			return nil, fmt.Errorf("mailbox %d: %s is there already", id, to)
		}
		if err := os.Rename(filepath.Join(a.Path, had[id]), to); err != nil {
			return nil, err
		}
	}
	for _, mb := range mailboxes {
		if err := maildir.MakeFolder(filepath.Join(a.Path, dirs[mb.ID]), dirs[mb.ID] == ""); err != nil {
			return nil, err
		}
		if old, ok := had[mb.ID]; !ok || old != dirs[mb.ID] {
			if err := s.Store.SetMaildirFolder(ctx, a.ID, mb.ID, dirs[mb.ID], false); err != nil {
				return nil, err
			}
		}
	}
	return dirs, nil
}

func exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// subscriptions writes the subscriptions file when it changed.
func subscriptions(root string, mailboxes []store.Mailbox) error {
	all := paths(mailboxes)
	var list [][]string
	for _, mb := range mailboxes {
		if mb.IsSubscribed {
			list = append(list, all[mb.ID])
		}
	}
	slices.SortFunc(list, func(a, b []string) int { return strings.Compare(strings.Join(a, "\t"), strings.Join(b, "\t")) })
	var b strings.Builder
	b.WriteString("V\t2\n\n")
	for _, p := range list {
		b.WriteString(strings.Join(p, "\t") + "\n")
	}
	if had, err := os.ReadFile(filepath.Join(root, "subscriptions")); err == nil && string(had) == b.String() {
		return nil
	}
	return maildir.WriteSubscriptions(root, list)
}

// folder brings the files of one mailbox up to date.
type folder struct {
	ctx     context.Context
	sync    *Sync
	dir     string
	mailbox store.Mailbox
	whole   bool
}

// update gives the files of changed messages their flags, links in the new ones and removes
// those that left. With whole, changed are all of them.
func (f *folder) update(changed []store.MaildirMessage, gone []uint32) error {
	list, err := maildir.ReadUIDList(f.dir)
	if err != nil {
		return err
	}
	rewrite := f.whole || len(gone) > 0 || list.UIDValidity == 0
	if list.UIDValidity != f.mailbox.UIDValidity {
		if len(list.Entries) > 0 {
			// Those of Dovecot, most likely: they stay until the folder is imported.
			return fmt.Errorf("%s has the UIDs of another server (UIDVALIDITY %d, here %d): import it with import:maildir --in-place first",
				f.dir, list.UIDValidity, f.mailbox.UIDValidity)
		}
		list = maildir.UIDList{UIDValidity: f.mailbox.UIDValidity, GUID: cmp.Or(list.GUID, maildir.NewGUID())}
		rewrite = true
	}
	files, err := f.files()
	if err != nil {
		return err
	}
	keywords, err := maildir.ReadKeywords(f.dir)
	if err != nil {
		return err
	}
	k := keywordLetters{list: keywords}
	bases := map[uint32]string{}
	for _, e := range list.Entries {
		bases[e.UID] = e.Base
	}
	var (
		added  []maildir.UIDEntry
		behind bool
	)
	for _, m := range changed {
		letters := k.letters(m)
		base, known := bases[m.UID]
		if known {
			if name, ok := files[base]; ok {
				want := filepath.Join("cur", maildir.FileName(base, letters))
				if name != want {
					if err := os.Rename(filepath.Join(f.dir, name), filepath.Join(f.dir, want)); err != nil {
						return err
					}
				}
				continue
			}
		}
		source, _, err := f.sync.Blobs.Path(m.Blob)
		if errors.Is(err, blob.ErrNotFound) {
			// In the database still, for a few seconds; otherwise it is lost, which is an error.
			pending, err := f.sync.Store.PendingContent(f.ctx, []blob.ID{m.Blob})
			if err != nil {
				return err
			}
			if _, ok := pending[m.Blob]; !ok {
				return fmt.Errorf("message %d: %w", m.ID, blob.ErrNotFound)
			}
			behind = true
			continue
		}
		if err != nil {
			return err
		}
		if !known {
			info, err := os.Stat(source)
			if err != nil {
				return err
			}
			base = maildir.Base(m.Received, m.ID, f.sync.Host, info.Size(), m.Size)
		}
		if err := os.Link(source, filepath.Join(f.dir, "cur", maildir.FileName(base, letters))); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if !known {
			added = append(added, maildir.UIDEntry{UID: m.UID, Base: base})
			bases[m.UID] = base
		}
	}
	for _, uid := range gone {
		base, ok := bases[uid]
		if !ok {
			continue
		}
		if name, ok := files[base]; ok {
			if err := os.Remove(filepath.Join(f.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		delete(bases, uid)
	}
	if k.changed {
		if err := maildir.WriteKeywords(f.dir, k.list); err != nil {
			return err
		}
	}
	switch {
	case rewrite:
		entries := slices.DeleteFunc(slices.Concat(list.Entries, added), func(e maildir.UIDEntry) bool { _, ok := bases[e.UID]; return !ok })
		slices.SortFunc(entries, func(a, b maildir.UIDEntry) int { return cmp.Compare(a.UID, b.UID) })
		entries = slices.CompactFunc(entries, func(a, b maildir.UIDEntry) bool { return a.UID == b.UID })
		list.Entries, list.UIDNext = entries, max(list.UIDNext, f.mailbox.UIDNext)
		if len(entries) > 0 {
			list.UIDNext = max(list.UIDNext, entries[len(entries)-1].UID+1)
		}
		err = maildir.WriteUIDList(f.dir, list)
	case len(added) > 0:
		slices.SortFunc(added, func(a, b maildir.UIDEntry) int { return cmp.Compare(a.UID, b.UID) })
		err = maildir.AppendUIDList(f.dir, added)
	}
	if err != nil {
		return err
	}
	if behind {
		return errBehind
	}
	return nil
}

// files gives the files of the folder by their base: "cur/name" or "new/name".
func (f *folder) files() (map[string]string, error) {
	files := map[string]string{}
	for _, sub := range []string{"new", "cur"} {
		entries, err := os.ReadDir(filepath.Join(f.dir, sub))
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			base, _, _ := strings.Cut(e.Name(), ":")
			files[base] = filepath.Join(sub, e.Name())
		}
	}
	return files, nil
}

// keywordLetters gives keywords the letters of dovecot-keywords, and new ones the next free one:
// there are 26 of them, more keywords are only in the database.
type keywordLetters struct {
	list    [26]string
	changed bool
}

// letters gives the letters of the flags and keywords of a message, in no order.
func (k *keywordLetters) letters(m store.MaildirMessage) string {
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
		if letter, ok := k.letter(keyword); ok {
			b.WriteByte(letter)
		}
	}
	return b.String()
}

func (k *keywordLetters) letter(keyword string) (byte, bool) {
	free := -1
	for i, name := range k.list {
		if strings.EqualFold(name, keyword) {
			return 'a' + byte(i), true
		}
		if name == "" && free < 0 {
			free = i
		}
	}
	if free < 0 {
		return 0, false
	}
	k.list[free], k.changed = keyword, true
	return 'a' + byte(free), true
}
