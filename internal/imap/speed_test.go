// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// BenchmarkLargeMailbox does what a mail program does in a mailbox with 50,000 messages.
func BenchmarkLargeMailbox(b *testing.B) {
	const messages = 50_000
	f := newFixture(b, func(s *server) { s.TLS = nil })
	// They are copies of a few, because only the rows of the others are read.
	for i := range 1000 {
		f.deliver(fmt.Sprintf("From: Ada <ada@example.com>\nTo: list@example.com\nSubject: Message %d\nMessage-ID: <%d@example.com>\nDate: Mon, 2 Mar 2026 10:00:00 +0100\n\n%s",
			i, i, strings.Repeat(strings.Repeat("x", 75)+"\n", 52)))
	}
	for {
		pending, err := f.store.LastPendingBlob(f.ctx)
		if err != nil {
			b.Fatal(err)
		}
		if pending == 0 {
			break
		}
		if _, err := f.store.MovePendingBlobs(f.ctx, pending); err != nil {
			b.Fatal(err)
		}
	}
	for count := 1000; count < messages; {
		copied, err := f.store.CopyMessages(f.ctx, f.ada, f.inbox, store.AllUIDs, f.inbox, false)
		if err != nil {
			b.Fatal(err)
		}
		count += len(copied.To)
	}
	conn, err := net.Dial("tcp", f.starttls)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 256<<10)
	do := func(command string) {
		if _, err := io.WriteString(conn, "a "+command+"\r\n"); err != nil {
			b.Fatal(err)
		}
		for {
			line, err := r.ReadSlice('\n')
			if err != nil && err != bufio.ErrBufferFull {
				b.Fatal(err)
			}
			if len(line) > 2 && line[0] == 'a' && line[1] == ' ' {
				if string(line[2:4]) != "OK" {
					b.Fatal(string(line))
				}
				return
			}
		}
	}
	if _, err := r.ReadString('\n'); err != nil {
		b.Fatal(err)
	}
	do("LOGIN ada@example.com secret")
	do("SELECT INBOX")
	for _, command := range []string{
		"SELECT INBOX",
		"UID FETCH 1:* (FLAGS)",
		"FETCH 1:5000 (UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT MESSAGE-ID REFERENCES CONTENT-TYPE)])",
		"FETCH 1:1000 (UID ENVELOPE BODYSTRUCTURE)",
		"FETCH 777 (FLAGS BODY.PEEK[])",
		"NOOP",
		"SEARCH UNSEEN",
		"SEARCH SUBJECT 999",
		"SEARCH 1:5000 BODY nowhere",
		"UID SORT (ARRIVAL) UTF-8 ALL",
		"UID SORT (REVERSE DATE) UTF-8 ALL",
		"UID SORT (SUBJECT DATE) UTF-8 ALL",
		"UID SORT (FROM) UTF-8 ALL",
		"UID THREAD REFERENCES UTF-8 ALL",
		"UID THREAD REFS UTF-8 ALL",
	} {
		b.Run(strings.ReplaceAll(command, " ", "_"), func(b *testing.B) {
			for b.Loop() {
				do(command)
			}
		})
	}
}
