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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// MboxInfo is what an mbox says of a message besides its bytes.
type MboxInfo struct {
	ReceivedAt time.Time
	Flags      store.Flags
	Keywords   []string
	Deleted    bool
}

// MboxReader reads the messages of an mbox: of the mboxrd kind (RFC 4155), and of the older mboxo,
// as mutt and Thunderbird write them.
type MboxReader struct {
	r    *bufio.Reader
	from []byte
}

// NewMboxReader reads an mbox.
func NewMboxReader(r io.Reader) *MboxReader {
	return &MboxReader{r: bufio.NewReaderSize(r, 64<<10)}
}

// line reads a line without its end. A line longer than the buffer comes in parts, and long says
// that more of it follows.
func (m *MboxReader) line() (line []byte, long bool, err error) {
	line, err = m.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return line, true, nil
	}
	if len(line) == 0 && err != nil {
		return nil, false, err
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), false, nil
}

// Next writes the next message into w with every line ending in CRLF, without the headers that
// carry flags in an mbox, and gives what those said. At the end it returns io.EOF.
func (m *MboxReader) Next(w io.Writer) (MboxInfo, error) {
	var info MboxInfo
	for m.from == nil {
		line, long, err := m.line()
		if err != nil {
			return info, err
		}
		if !long && bytes.HasPrefix(line, []byte("From ")) {
			m.from = slices.Clone(line)
		}
	}
	info.ReceivedAt = fromDate(string(m.from))
	m.from = nil
	out := bufio.NewWriterSize(w, 64<<10)
	inHeader, skipping, blanks, midLine := true, false, 0, false
	for {
		line, long, err := m.line()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return info, err
		}
		if midLine || long {
			// A very long line, in parts.
			if !midLine {
				for ; blanks > 0; blanks-- {
					out.WriteString("\r\n")
				}
			}
			out.Write(line)
			if !long {
				out.WriteString("\r\n")
			}
			midLine = long
			continue
		}
		if bytes.HasPrefix(line, []byte("From ")) {
			m.from = slices.Clone(line)
			break
		}
		if inHeader {
			if len(line) == 0 {
				inHeader = false
			} else if line[0] == ' ' || line[0] == '\t' {
				if skipping {
					continue
				}
			} else {
				name, value, _ := bytes.Cut(line, []byte(":"))
				if skipping = mboxHeader(&info, strings.ToLower(string(name)), strings.TrimSpace(string(value))); skipping {
					continue
				}
			}
		}
		if len(line) == 0 && !inHeader {
			// The empty line before the next From line is of the mbox, not of the message.
			blanks++
			continue
		}
		for ; blanks > 0; blanks-- {
			out.WriteString("\r\n")
		}
		// mboxrd: a line of the message that looked like a From line got a > more.
		if bytes.HasPrefix(bytes.TrimLeft(line, ">"), []byte("From ")) && line[0] == '>' {
			line = line[1:]
		}
		out.Write(line)
		out.WriteString("\r\n")
	}
	if blanks > 1 {
		out.WriteString(strings.Repeat("\r\n", blanks-1))
	}
	return info, out.Flush()
}

// mboxHeader reads a header that carries flags in an mbox, and tells whether it was one.
func mboxHeader(info *MboxInfo, name, value string) bool {
	switch name {
	case "status":
		if strings.Contains(value, "R") {
			info.Flags |= store.Seen
		}
	case "x-status":
		for _, f := range []struct {
			letter string
			flag   store.Flags
		}{{"A", store.Answered}, {"F", store.Flagged}, {"T", store.Draft}} {
			if strings.Contains(value, f.letter) {
				info.Flags |= f.flag
			}
		}
		info.Deleted = info.Deleted || strings.Contains(value, "D")
	case "x-keywords", "x-mozilla-keys":
		for _, k := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if k = strings.ToLower(k); !slices.Contains(info.Keywords, k) {
				info.Keywords = append(info.Keywords, k)
			}
		}
	case "x-mozilla-status":
		// Thunderbird: hex bits, 1 read, 2 replied, 4 marked, 8 deleted.
		bits, err := strconv.ParseUint(value, 16, 16)
		if err != nil {
			return true
		}
		for _, f := range []struct {
			bit  uint64
			flag store.Flags
		}{{1, store.Seen}, {2, store.Answered}, {4, store.Flagged}} {
			if bits&f.bit != 0 {
				info.Flags |= f.flag
			}
		}
		info.Deleted = info.Deleted || bits&8 != 0
	case "x-mozilla-status2":
	default:
		return false
	}
	return true
}

// fromDate reads the date of a From line, "From sender Mon Jan  2 15:04:05 2006", or gives the
// zero time.
func fromDate(line string) time.Time {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return time.Time{}
	}
	rest := strings.Join(fields[2:], " ")
	for _, layout := range []string{"Mon Jan 2 15:04:05 2006", "Mon Jan 2 15:04:05 MST 2006", "Mon Jan 2 15:04:05 -0700 2006", "Mon Jan 2 15:04:05 2006 -0700"} {
		if t, err := time.Parse(layout, rest); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// mboxLimit is how large a message in an mbox can be.
const mboxLimit = 2 << 30

// ImportMbox adds the messages of an mbox to the account of an address: of a file, to the mailbox
// with its name (INBOX.mbox to the inbox), or of every mbox in a directory, also as Thunderbird keeps
// them (Folder and Folder.sbd/). Mailboxes that are not there are made. Out gets how many each got.
// It adds every message again when it runs again.
func ImportMbox(ctx context.Context, o RestoreOptions, a address.Address, path string) error {
	account, err := o.Store.FindAccount(ctx, a)
	if err != nil {
		return fmt.Errorf("%s: %w", a, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return importMboxFile(ctx, o, account, path, []string{mboxName(filepath.Base(path))})
	}
	return filepath.WalkDir(path, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(name, ".msf") || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		if !isMbox(name) {
			return nil
		}
		rel, err := filepath.Rel(path, name)
		if err != nil {
			return err
		}
		var folder []string
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			folder = append(folder, mboxName(strings.TrimSuffix(part, ".sbd")))
		}
		return importMboxFile(ctx, o, account, name, folder)
	})
}

// mboxName gives the name of a mailbox for the name of a file.
func mboxName(name string) string { return strings.TrimSuffix(name, ".mbox") }

// isMbox tells whether a file starts as an mbox does.
func isMbox(name string) bool {
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	start := make([]byte, 5)
	n, _ := io.ReadFull(f, start)
	return string(start[:n]) == "From "
}

func importMboxFile(ctx context.Context, o RestoreOptions, account uint64, name string, folder []string) error {
	mailbox, err := findMailbox(ctx, o.Store, account, folder)
	if err != nil {
		return fmt.Errorf("%s: %w", strings.Join(folder, "/"), err)
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	r := NewMboxReader(f)
	added := 0
	for done := false; !done; {
		var (
			batch   []store.NewMessage
			deleted []int
			size    int64
		)
		for len(batch) < restoreBatch && size < restoreBatchBytes {
			spool := o.Spooler.New(mboxLimit)
			info, err := r.Next(spool)
			if errors.Is(err, io.EOF) {
				spool.Close()
				done = true
				break
			}
			if err == nil {
				err = spool.Flush()
			}
			if err != nil {
				spool.Close()
				closeAll(batch)
				return fmt.Errorf("%s: %w", name, err)
			}
			if info.ReceivedAt.IsZero() {
				info.ReceivedAt = time.Now().UTC()
			}
			if info.Deleted {
				deleted = append(deleted, len(batch))
			}
			batch = append(batch, store.NewMessage{Content: spool, Mailboxes: []uint64{mailbox}, ReceivedAt: info.ReceivedAt,
				Flags: info.Flags, Keywords: info.Keywords})
			size += spool.Size()
		}
		if len(batch) == 0 {
			break
		}
		done2, err := o.Store.AddMessages(ctx, account, batch)
		closeAll(batch)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		var uids uidset.Set
		for _, i := range deleted {
			uids.Add(done2[i].UID)
		}
		if len(uids) > 0 {
			if _, err := o.Store.ChangeMailboxFlags(ctx, account, mailbox, uids, store.MailboxFlags{AddDeleted: true}); err != nil {
				return err
			}
		}
		added += len(batch)
	}
	fmt.Fprintf(o.Out, "%s: %d added\n", strings.Join(folder, "/"), added)
	return nil
}

func closeAll(batch []store.NewMessage) {
	for _, n := range batch {
		n.Content.Close()
	}
}

// findMailbox gives the mailbox of a path of names, and makes those that are not there. INBOX, in
// any case, is the inbox.
func findMailbox(ctx context.Context, s *store.Store, account uint64, path []string) (uint64, error) {
	var parent uint64
	for i, name := range path {
		if i == 0 && strings.EqualFold(name, "INBOX") {
			id, err := s.MailboxByRole(ctx, account, store.RoleInbox)
			if err != nil {
				return 0, err
			}
			parent = id
			continue
		}
		id, err := s.MailboxByName(ctx, account, parent, name)
		if errors.Is(err, store.ErrNotFound) {
			id, err = s.AddMailbox(ctx, account, store.NewMailbox{Parent: parent, Name: name})
		}
		if err != nil {
			return 0, err
		}
		parent = id
	}
	return parent, nil
}
