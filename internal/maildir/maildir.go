// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package maildir reads the mail of another mail server from a Maildir++ directory, as Dovecot
// and Courier keep it: the folders, their UIDs, and the flags and keywords of every message.
package maildir

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/utf7"
)

// Folder is a mailbox in a maildir.
type Folder struct {
	// Path has the names from the top level: ["INBOX"] for the maildir itself, ["Archive",
	// "2023"] for .Archive.2023. Without spaces at the start and end of a name, which Dovecot
	// allows and Misiv does not, and with " (2)" after it when another folder has that name
	// already: Dir is where the folder is.
	Path []string
	// Dir has cur/ and new/.
	Dir string
	// UIDValidity and UIDNext are those of Dovecot or Courier, both 0 when neither had the folder.
	UIDValidity, UIDNext uint32
	// Subscribed: a mail program shows it.
	Subscribed bool
}

// Name gives the path as a mail program shows it.
func (f Folder) Name() string { return strings.Join(f.Path, "/") }

// Folders reads the folders of a maildir, parents before their children.
func Folders(root string) ([]Folder, error) {
	if _, err := os.Stat(filepath.Join(root, "cur")); err != nil {
		return nil, fmt.Errorf("%s is not a maildir: %w", root, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	subscriptions, err := readSubscriptions(filepath.Join(root, "subscriptions"))
	if err != nil {
		return nil, err
	}
	folders := []Folder{{Path: []string{"INBOX"}, Dir: root}}
	var trimmed []int
	for _, entry := range entries {
		name, ok := strings.CutPrefix(entry.Name(), ".")
		// .dovecot.lda-dupes is the list of Dovecot of the messages it delivered, with a
		// directory .dovecot.lda-dupes.locks next to it: no folders of the account.
		if !ok || name == "" || name == "." || strings.HasPrefix(name, "dovecot.lda-dupes") {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if info, err := os.Stat(filepath.Join(dir, "cur")); err != nil || !info.IsDir() {
			continue
		}
		path, err := folderPath(name)
		if err != nil {
			return nil, fmt.Errorf("folder %s: %w", entry.Name(), err)
		}
		// The subscriptions have the names as they are.
		subscribed := subscriptions == nil || subscriptions[strings.Join(path, ".")] || subscriptions[strings.Join(path, "/")]
		trim := false
		for i, part := range path {
			if path[i] = strings.TrimSpace(part); path[i] == "" {
				return nil, fmt.Errorf("folder %s: a name of only spaces", entry.Name())
			}
			trim = trim || path[i] != part
		}
		if trim {
			trimmed = append(trimmed, len(folders))
		}
		folders = append(folders, Folder{Path: path, Dir: dir, Subscribed: subscribed})
	}
	// "Name" and "Name " are two folders.
	taken := map[string]bool{}
	for i, f := range folders {
		if !slices.Contains(trimmed, i) {
			taken[strings.ToLower(f.Name())] = true
		}
	}
	for _, i := range trimmed {
		f := &folders[i]
		last := f.Path[len(f.Path)-1]
		for n := 2; taken[strings.ToLower(f.Name())]; n++ {
			f.Path[len(f.Path)-1] = fmt.Sprintf("%s (%d)", last, n)
		}
		taken[strings.ToLower(f.Name())] = true
	}
	// The inbox is always there.
	folders[0].Subscribed = true
	for i := range folders {
		f := &folders[i]
		if f.UIDValidity, f.UIDNext, err = readUIDHeader(f.Dir); err != nil {
			return nil, fmt.Errorf("folder %s: %w", f.Name(), err)
		}
	}
	slices.SortStableFunc(folders, func(a, b Folder) int {
		if n := len(a.Path) - len(b.Path); n != 0 {
			return n
		}
		return strings.Compare(a.Name(), b.Name())
	})
	return folders, nil
}

// folderPath reads the name of a folder: names separated by dots, in modified UTF-7 unless
// Dovecot was told to write UTF-8.
func folderPath(name string) ([]string, error) {
	path := strings.Split(name, ".")
	for i, part := range path {
		if part == "" {
			return nil, errors.New("an empty name")
		}
		if decoded, ok := utf7.Decode(part); ok {
			path[i] = decoded
		} else if !utf8.ValidString(part) {
			return nil, errors.New("neither modified UTF-7 nor UTF-8")
		}
	}
	return path, nil
}

// readSubscriptions reads the folders a mail program shows, or nil without the file. Dovecot
// writes "V\t2" and then every path with tabs between the names; before that, and Courier,
// the names as IMAP has them.
func readSubscriptions(name string) (map[string]bool, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	list := map[string]bool{}
	lines := strings.Split(string(data), "\n")
	tabs := len(lines) > 0 && strings.HasPrefix(lines[0], "V\t")
	if tabs {
		lines = lines[1:]
	}
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if tabs {
			line = strings.ReplaceAll(line, "\t", "/")
		}
		if decoded, ok := utf7.Decode(line); ok {
			line = decoded
		}
		list[line] = true
	}
	return list, nil
}

// uidFiles are where Dovecot and Courier keep the UIDs, in this order.
var uidFiles = []string{"dovecot-uidlist", "courierimapuiddb"}

// readUIDHeader reads the UIDVALIDITY and the next UID of a folder.
func readUIDHeader(dir string) (uidvalidity, uidnext uint32, err error) {
	list, err := ReadUIDList(dir)
	return list.UIDValidity, list.UIDNext, err
}

// parseUIDHeader reads "3 V1700000000 N42 G..." of version 3, and "1 1700000000 42" of
// version 1 and of Courier.
func parseUIDHeader(line string) (uidvalidity, uidnext uint32, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return 0, 0, false
	}
	switch fields[0] {
	case "1":
		v, err1 := strconv.ParseUint(fields[1], 10, 32)
		n, err2 := strconv.ParseUint(fields[2], 10, 32)
		return uint32(v), uint32(n), err1 == nil && err2 == nil && v != 0
	case "3":
		for _, field := range fields[1:] {
			if field == "" {
				continue
			}
			value, err := strconv.ParseUint(field[1:], 10, 32)
			switch field[0] {
			case 'V':
				uidvalidity, ok = uint32(value), err == nil && value != 0
				if !ok {
					return 0, 0, false
				}
			case 'N':
				if err != nil {
					return 0, 0, false
				}
				uidnext = uint32(value)
			}
		}
		return uidvalidity, uidnext, ok
	}
	return 0, 0, false
}

// Message is a message in a folder.
type Message struct {
	// UID is 0 for one that Dovecot or Courier did not see yet.
	UID uint32
	// File is where it is.
	File string
	// Received is when it came in: the time the file was last written.
	Received time.Time
	// Size is that of the file.
	Size int64
	// Flags are the letters of Maildir: P passed, R replied, S seen, T trashed, D draft and F
	// flagged.
	Flags string
	// Keywords are those of Dovecot, as their names.
	Keywords []string
}

// Has tells whether a message has a flag of Maildir.
func (m Message) Has(flag byte) bool { return strings.IndexByte(m.Flags, flag) >= 0 }

// Messages reads the messages of a folder, in the order of their UIDs, and those without one
// last.
func (f Folder) Messages() ([]Message, error) {
	uids, err := readUIDs(f.Dir)
	if err != nil {
		return nil, err
	}
	keywords, err := readKeywords(filepath.Join(f.Dir, "dovecot-keywords"))
	if err != nil {
		return nil, err
	}
	var list []Message
	for _, sub := range []string{"cur", "new"} {
		entries, err := os.ReadDir(filepath.Join(f.Dir, sub))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				// Moved to cur/ meanwhile, or gone.
				continue
			}
			if err != nil {
				return nil, err
			}
			base, info2, _ := strings.Cut(entry.Name(), ":")
			m := Message{UID: uids[base], File: filepath.Join(f.Dir, sub, entry.Name()), Received: info.ModTime(), Size: info.Size()}
			if flags, ok := strings.CutPrefix(info2, "2,"); ok {
				for _, letter := range []byte(flags) {
					if letter >= 'a' && letter <= 'z' {
						if name := keywords[letter-'a']; name != "" {
							m.Keywords = append(m.Keywords, name)
						}
					} else {
						m.Flags += string(letter)
					}
				}
			}
			list = append(list, m)
		}
	}
	slices.SortStableFunc(list, func(a, b Message) int {
		switch {
		case a.UID == b.UID:
			return strings.Compare(a.File, b.File)
		case a.UID == 0:
			return 1
		case b.UID == 0:
			return -1
		case a.UID < b.UID:
			return -1
		}
		return 1
	})
	return list, nil
}

// readUIDs reads which file has which UID.
func readUIDs(dir string) (map[string]uint32, error) {
	uids := map[string]uint32{}
	for _, name := range uidFiles {
		f, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, 1<<20)
		version := ""
		for lines.Scan() {
			line := lines.Text()
			if version == "" {
				version, _, _ = strings.Cut(line, " ")
				continue
			}
			number, rest, _ := strings.Cut(line, " ")
			uid, err := strconv.ParseUint(number, 10, 32)
			if err != nil || uid == 0 {
				continue
			}
			file := rest
			if version == "3" {
				// Fields come first, and the name after a colon.
				_, file, _ = strings.Cut(rest, ":")
			}
			// Courier keeps the flags with the name.
			file, _, _ = strings.Cut(strings.TrimSpace(file), ":")
			if file != "" {
				uids[file] = uint32(uid)
			}
		}
		return uids, lines.Err()
	}
	return uids, nil
}

// readKeywords reads which letter is which keyword: "0 $Forwarded" is a.
func readKeywords(name string) ([26]string, error) {
	var list [26]string
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return list, nil
	}
	if err != nil {
		return list, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		number, keyword, ok := strings.Cut(strings.TrimSpace(line), " ")
		i, err := strconv.Atoi(number)
		if ok && err == nil && i >= 0 && i < len(list) {
			list[i] = keyword
		}
	}
	return list, nil
}
