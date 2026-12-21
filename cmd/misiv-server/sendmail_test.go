// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/changes"
	"github.com/gsid-nl/misiv-server/internal/localmail"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/queueworker"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/testdb"
)

// keepQueue gives each message it is told of to the test.
type keepQueue chan store.Due

func (q keepQueue) Add(_ context.Context, due []store.Due) error {
	for _, d := range due {
		q <- d
	}
	return nil
}

// The command as cron, websites and people use it, with the server at the other end.
func TestSendmail(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	dir := t.TempDir()
	disk, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	spooler, err := blob.NewSpooler(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(testdb.New(t), disk, changes.NewHub())
	if err := s.AddDomain(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	ada := address.Address{Local: "ada", Domain: "example.com"}
	id, err := s.AddAccount(ctx, store.NewAccount{Address: ada})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddAddress(ctx, id, address.Address{Local: "shop", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAccount(ctx, store.NewAccount{Address: address.Address{Local: "grace", Domain: "example.com"}}); err != nil {
		t.Fatal(err)
	}
	queue := make(keepQueue, 100)
	log := slog.New(slog.DiscardHandler)
	out := outbox.New(outbox.Options{Hostname: "mail.example.com", Store: s, Queue: queue, Spooler: spooler, Log: log})
	defer out.Close()
	through, err := queueworker.NewThrough(filepath.Join(dir, "queue"), s, out, log)
	if err != nil {
		t.Fatal(err)
	}
	// It can still be making its next log file when the test ends.
	t.Cleanup(func() { through.Dir.Close() })

	socket := filepath.Join(dir, "sendmail.sock")
	mail := func(in string, args ...string) (code int, answer string) {
		var errs bytes.Buffer
		code = sendmail(socket, args, strings.NewReader(in), &errs)
		return code, errs.String()
	}
	if code, answer := mail("hi", "root"); code != exitTryAgain || !strings.Contains(answer, "is misiv-server running") {
		t.Errorf("without a server: %d %s", code, answer)
	}
	listener, err := localmail.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	running.Go(func() {
		if err := localmail.Serve(ctx, listener, localmail.Options{
			Account: ada, Hostname: "mail.example.com", MaxMessageBytes: 10_000, Store: s, Outbox: out, Spooler: spooler, Log: log,
		}); err != nil {
			t.Error(err)
		}
	})
	defer running.Wait()
	defer stop()

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	local := me.Username + " on mail.example.com"
	for name, test := range map[string]struct {
		in   string
		args []string
		to   []string
		want []string // lines in the message
		not  string
	}{
		"cron": {
			"From: root (Cron Daemon)\nTo: root\nSubject: Cron <root@mail> backup\n\nThe disk is full\n",
			[]string{"-FCronDaemon", "-i", "-B8BITMIME", "-oem", "root"}, []string{"ada@example.com"},
			[]string{`From: "Cron Daemon (` + local + `)" <ada@example.com>`, "To: root@mail.example.com", "Subject: Cron <root@mail> backup", "The disk is full"}, "Reply-To",
		},
		"a website, with the address of a visitor": {
			"To: grace@example.com, someone@example.net\nBcc: ada@example.com\nFrom: Visitor <visitor@example.org>\nSubject: Question\n\nHello\n.\nthere\n",
			[]string{"-t", "-i", "-fwww@site.example"}, []string{"ada@example.com", "grace@example.com", "someone@example.net"},
			[]string{`From: "Visitor (` + local + `)" <ada@example.com>`, "Reply-To: <visitor@example.org>", "To: grace@example.com, someone@example.net", ".", "there"}, "Bcc",
		},
		"an address of the account": {
			"From: Shop <shop@example.com>\r\nTo: someone@example.net\r\n\r\nThank you\r\n",
			[]string{"-ti"}, []string{"someone@example.net"}, []string{"From: Shop <shop@example.com>", "Thank you"}, "Reply-To",
		},
		"typed by a person": {
			"The disk is full\n.\nnot this\n", []string{"-f", "root", "--", "root", "someone@example.net"}, []string{"ada@example.com", "someone@example.net"},
			[]string{`From: "` + local + `" <ada@example.com>`, "To: root@mail.example.com,", "\tsomeone@example.net", "", "The disk is full"}, "not this",
		},
		"a name that is not ASCII": {
			"From: =?utf-8?q?Zo=C3=AB?= <zoe@example.org>\nTo: undisclosed-recipients:;\n\nHi\n", []string{"someone@example.net"}, []string{"someone@example.net"},
			[]string{"Reply-To: <zoe@example.org>", "To: undisclosed-recipients:;", "Hi"}, "Zo\xc3\xab",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if code, answer := mail(test.in, test.args...); code != 0 {
				t.Fatalf("%d %s", code, answer)
			}
			var to []string
			var content string
			for range test.to {
				d, err := s.Deliveries(ctx, []uint64{(<-queue).Delivery})
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range d[0].Recipients {
					to = append(to, r.Address)
				}
				if d[0].Sender != "ada@example.com" {
					t.Errorf("the sender is %s", d[0].Sender)
				}
				file, err := s.OpenKnownBlob(ctx, d[0].Blob)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(file)
				file.Close()
				if err != nil {
					t.Fatal(err)
				}
				content = d[0].Header + string(body)
				if len(to) == len(test.to) {
					break // two recipients in one domain are one delivery
				}
			}
			if slices.Sort(to); !slices.Equal(to, test.to) {
				t.Errorf("it goes to %q", to)
			}
			lines := strings.Split(content, "\r\n")
			for _, want := range test.want {
				if !slices.Contains(lines, want) {
					t.Errorf("there is no line %q in\n%s", want, content)
				}
			}
			if strings.Contains(content, test.not) {
				t.Errorf("there is %q in\n%s", test.not, content)
			}
		})
	}

	for name, test := range map[string]struct {
		in   string
		args []string
		code int
		want string
	}{
		"nobody":         {"Subject: Hi\n\nHi\n", []string{"-t"}, exitUnavailable, "no recipients"},
		"no such user":   {"Hi\n", []string{"nobody@example.com"}, exitUnavailable, "nobody@example.com: this address does not exist"},
		"a trick":        {"Hi\n", []string{"root\r\nBcc: x"}, exitUnavailable, "not a valid address"},
		"too large":      {strings.Repeat("a line of text\n", 1000), []string{"root"}, exitUnavailable, "too large"},
		"the queue":      {"", []string{"-bp"}, exitUsage, "can only send"},
		"newaliases":     {"", []string{"-bi"}, 0, ""},
		"flush the mail": {"", []string{"-q"}, 0, ""},
	} {
		if code, answer := mail(test.in, test.args...); code != test.code || !strings.Contains(answer, test.want) {
			t.Errorf("%s: %d %s", name, code, answer)
		}
	}
	if err := s.UpdateAccount(ctx, id, store.AccountUpdate{Suspended: new(true)}); err != nil {
		t.Fatal(err)
	}
	if code, answer := mail("Hi\n", "root"); code != exitUnavailable || !strings.Contains(answer, "suspended") {
		t.Errorf("suspended: %d %s", code, answer)
	}
	select {
	case <-queue:
		t.Error("a message that was refused goes out")
	default:
	}
}
