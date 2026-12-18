// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package maildir

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/utf7"
)

// This writes a maildir as Dovecot does, for a server that keeps the mail where Dovecot had it:
// Dovecot can take it over again.

// FolderDir gives the directory of a folder in a maildir: the maildir itself for the inbox, and
// ".Name.Child" for the others, with the names in modified UTF-7. A dot in a name, which Dovecot
// does not allow, becomes "_".
func FolderDir(root string, path []string) string {
	if len(path) == 1 && strings.EqualFold(path[0], "INBOX") {
		return root
	}
	parts := make([]string, len(path))
	for i, name := range path {
		parts[i] = utf7.Encode(strings.ReplaceAll(name, ".", "_"))
	}
	return filepath.Join(root, "."+strings.Join(parts, "."))
}

// MakeFolder makes the directories of a folder when they are not there.
func MakeFolder(dir string, inbox bool) error {
	for _, sub := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return err
		}
	}
	if inbox {
		return nil
	}
	// Courier and Dovecot mark the ones that are not the inbox so.
	f, err := os.OpenFile(filepath.Join(dir, "maildirfolder"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// FileName gives the name of a file in cur/: its base, and the letters of its flags and keywords
// after ":2,", in the order of ASCII as Maildir wants them.
func FileName(base, flags string) string {
	letters := []byte(flags)
	slices.Sort(letters)
	return base + ":2," + string(slices.Compact(letters))
}

// Base gives a base for a new file: when it came in, a number of its own, the host, and its
// size, which Dovecot reads from the name. size is that of the file, and crlf that with a CR
// before every LF, as IMAP counts.
func Base(received time.Time, unique uint64, host string, size, crlf int64) string {
	host = strings.NewReplacer("/", `\057`, ":", `\072`, ",", `\054`).Replace(host)
	base := fmt.Sprintf("%d.M%dP0.%s,S=%d", received.Unix(), unique, host, size)
	if crlf != size {
		base += fmt.Sprintf(",W=%d", crlf)
	}
	return base
}

// UIDList is what dovecot-uidlist has.
type UIDList struct {
	UIDValidity, UIDNext uint32
	// GUID is that of the folder, in hex.
	GUID    string
	Entries []UIDEntry
}

// UIDEntry is a file with its UID.
type UIDEntry struct {
	UID uint32
	// Fields are those Dovecot wrote before the name, such as "W1234".
	Fields string
	Base   string
}

// ReadUIDList reads the UIDs of a folder, from Dovecot or Courier. The next UID is past the last
// one in the list too: Dovecot adds to the end without writing the first line again. Without a
// list it is empty, with UIDValidity 0.
func ReadUIDList(dir string) (UIDList, error) {
	var list UIDList
	for _, name := range uidFiles {
		f, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return list, err
		}
		defer f.Close()
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, 1<<20)
		if !lines.Scan() {
			return list, fmt.Errorf("%s: empty: %w", name, lines.Err())
		}
		header := strings.TrimSpace(lines.Text())
		var ok bool
		if list.UIDValidity, list.UIDNext, ok = parseUIDHeader(header); !ok {
			return list, fmt.Errorf("%s: a first line that is not known: %q", name, header)
		}
		version, _, _ := strings.Cut(header, " ")
		for field := range strings.FieldsSeq(header) {
			if guid, ok := strings.CutPrefix(field, "G"); ok && version == "3" {
				list.GUID = guid
			}
		}
		for lines.Scan() {
			number, rest, _ := strings.Cut(lines.Text(), " ")
			uid, err := strconv.ParseUint(number, 10, 32)
			if err != nil || uid == 0 {
				continue
			}
			e := UIDEntry{UID: uint32(uid)}
			file := rest
			if version == "3" {
				var fields string
				fields, file, _ = strings.Cut(rest, ":")
				e.Fields = strings.TrimSpace(fields)
			}
			e.Base, _, _ = strings.Cut(strings.TrimSpace(file), ":")
			if e.Base == "" {
				continue
			}
			list.Entries = append(list.Entries, e)
			list.UIDNext = max(list.UIDNext, e.UID+1)
		}
		return list, lines.Err()
	}
	return list, nil
}

// NewGUID gives a GUID for a new folder.
func NewGUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ErrLocked: Dovecot, or another process, is writing the UIDs of the folder.
var ErrLocked = errors.New("dovecot-uidlist is locked")

// lockStale is how old a lock of Dovecot is when its process is gone, as Dovecot itself takes it.
const lockStale = 2 * time.Minute

// lock takes the lock that Dovecot takes for dovecot-uidlist: a file next to it that only one can
// make. Its name is where a new list is written.
func lock(dir string) (*os.File, error) {
	name := filepath.Join(dir, "dovecot-uidlist.lock")
	for range 2 {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, err := os.Stat(name)
		if err == nil && time.Since(info.ModTime()) < lockStale {
			return nil, ErrLocked
		}
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return nil, ErrLocked
}

// WriteUIDList writes dovecot-uidlist again, as version 3.
func WriteUIDList(dir string, list UIDList) error {
	f, err := lock(dir)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "3 V%d N%d G%s\n", list.UIDValidity, list.UIDNext, list.GUID)
	for _, e := range list.Entries {
		writeEntry(w, e)
	}
	err = errors.Join(w.Flush(), f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, "dovecot-uidlist"))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// AppendUIDList adds files to the end of dovecot-uidlist, as Dovecot does, which leaves the
// first line as it is. The list must be there, as version 3.
func AppendUIDList(dir string, entries []UIDEntry) error {
	l, err := lock(dir)
	if err != nil {
		return err
	}
	defer os.Remove(l.Name())
	defer l.Close()
	f, err := os.OpenFile(filepath.Join(dir, "dovecot-uidlist"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, e := range entries {
		writeEntry(w, e)
	}
	return errors.Join(w.Flush(), f.Sync(), f.Close())
}

func writeEntry(w *bufio.Writer, e UIDEntry) {
	w.WriteString(strconv.FormatUint(uint64(e.UID), 10))
	if e.Fields != "" {
		w.WriteString(" " + e.Fields)
	}
	w.WriteString(" :" + e.Base + "\n")
}

// ReadKeywords reads which letter is which keyword in a folder: "0 $Forwarded" is a.
func ReadKeywords(dir string) ([26]string, error) {
	return readKeywords(filepath.Join(dir, "dovecot-keywords"))
}

// WriteKeywords writes dovecot-keywords.
func WriteKeywords(dir string, list [26]string) error {
	var b strings.Builder
	for i, keyword := range list {
		if keyword != "" {
			fmt.Fprintf(&b, "%d %s\n", i, keyword)
		}
	}
	return writeFile(filepath.Join(dir, "dovecot-keywords"), b.String())
}

// WriteSubscriptions writes the folders that are shown, as Dovecot 2.3 does: in UTF-8, with tabs
// between the names of a path.
func WriteSubscriptions(root string, paths [][]string) error {
	var b strings.Builder
	b.WriteString("V\t2\n\n")
	for _, path := range paths {
		b.WriteString(strings.Join(path, "\t") + "\n")
	}
	return writeFile(filepath.Join(root, "subscriptions"), b.String())
}

// writeFile writes a file in one go: it is there as it was, or as it is now.
func writeFile(name, content string) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".misiv-")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
