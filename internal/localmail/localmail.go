// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package localmail takes the mail of programs on the machine itself, such as cron and the
// websites on it, from the command sendmail. They have no password, so all of it goes out in the
// name of one account, which also gets the mail for the users of the machine, such as root.
//
// The command sends the message over a Unix socket, so the system tells which user it is.
package localmail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Socket is where the server takes it. systemd makes the directory.
const Socket = "/run/misiv-server/sendmail.sock"

const (
	maxRecipients = 1000
	timeout       = 2 * time.Minute
)

// Options are what the server needs for it.
type Options struct {
	// Account is the address of the account.
	Account         address.Address
	Hostname        string
	MaxMessageBytes int64
	Store           *store.Store
	Outbox          *outbox.Outbox
	Spooler         *blob.Spooler
	Log             *slog.Logger
}

// Listen opens the socket, for every user of the machine.
func Listen(path string) (net.Listener, error) {
	// One of a server that was killed.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	return listener, nil
}

type userKey struct{}

// Serve takes mail until the context is done.
func Serve(ctx context.Context, listener net.Listener, o Options) error {
	srv := &http.Server{
		Handler: &o, ReadTimeout: timeout, WriteTimeout: 2 * timeout,
		ErrorLog: slog.NewLogLogger(o.Log.Handler(), slog.LevelWarn),
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, userKey{}, userOf(conn))
		},
	}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		stopped <- srv.Shutdown(deadline)
	}()
	if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

// userOf gives the name of the user at the other end.
func userOf(conn net.Conn) string {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return "unknown"
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return "unknown"
	}
	var cred *unix.Ucred
	if failed := raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); failed != nil || err != nil {
		return "unknown"
	}
	id := strconv.FormatUint(uint64(cred.Uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}

// ServeHTTP takes one message: its recipients are in "to" and those in its header count too when
// "header" is there. The answer is a line of text for the person or the log.
func (o *Options) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	who, _ := r.Context().Value(userKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	query := r.URL.Query()
	id, recipients, err := o.take(ctx, who, query["to"], query.Has("header"), query.Get("name"), http.MaxBytesReader(w, r.Body, o.MaxMessageBytes))
	log := o.Log.With("user", who, "recipients", recipients)
	var refused refusal
	var large *http.MaxBytesError
	switch {
	case err == nil:
		log.Info("message of this machine accepted", "id", id)
		fmt.Fprintln(w, id)
	case errors.As(err, &large):
		log.Info("message of this machine refused", "reason", "too large")
		http.Error(w, "the message is too large", http.StatusRequestEntityTooLarge)
	case errors.As(err, &refused):
		log.Info("message of this machine refused", "reason", refused.Error())
		http.Error(w, refused.Error(), http.StatusUnprocessableEntity)
	default:
		log.Error("taking a message of this machine failed", "error", err)
		http.Error(w, "there is a problem at the mail server", http.StatusInternalServerError)
	}
}

// refusal is an error that trying again does not help for.
type refusal string

func (r refusal) Error() string { return string(r) }

func (o *Options) take(ctx context.Context, who string, to []string, fromHeader bool, name string, body io.Reader) (id uint64, recipients int, err error) {
	account, err := o.Store.Account(ctx, o.Account)
	if errors.Is(err, store.ErrNotFound) {
		return 0, 0, fmt.Errorf("MISIV_SENDMAIL_ACCOUNT: %w", err)
	}
	if err != nil {
		return 0, 0, err
	}
	if account.Suspended {
		return 0, 0, refusal("the account for mail of this machine is suspended")
	}

	in := o.Spooler.Passing(2 * o.MaxMessageBytes)
	defer in.Close()
	if err := message.Normalize(in, body); err != nil {
		return 0, 0, err
	}
	header, start, err := message.ReadHeader(io.NewSectionReader(in.Reader(), 0, in.Size()))
	if errors.Is(err, message.ErrHeader) {
		// Such as: echo The disk is full | sendmail root
		header, start, err = nil, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}

	if fromHeader {
		for _, field := range []string{"To", "Cc", "Bcc"} {
			for _, f := range header.All(field) {
				for _, a := range message.ParseAddresses(f.Value()) {
					to = append(to, a.Email)
				}
			}
		}
	}
	m := outbox.Message{Account: account.ID, Sender: o.Account.String()}
	if m.Recipients, err = o.recipients(ctx, to); err != nil {
		return 0, len(to), err
	}
	if header, err = o.complete(ctx, account.ID, header, who, name, to); err != nil {
		return 0, len(to), err
	}

	out := o.Spooler.New(1 << 62)
	defer out.Close()
	for _, f := range header {
		if _, err := out.Write(f.Raw); err != nil {
			return 0, len(to), err
		}
	}
	if _, err := io.WriteString(out, "\r\n"); err != nil {
		return 0, len(to), err
	}
	if _, err := io.Copy(out, io.NewSectionReader(in.Reader(), start, in.Size()-start)); err != nil {
		return 0, len(to), err
	}
	m.Content, m.Spool = out.Reader(), out
	sent, err := o.Outbox.Send(ctx, m)
	for _, refused := range []error{outbox.ErrTooMany, message.ErrHeader, message.ErrAuthor} {
		if errors.Is(err, refused) {
			err = refusal(err.Error())
		}
	}
	return sent.ID, len(to), err
}

// here tells whether an address is of a user of this machine: root, or root@mail.example.com.
func (o *Options) here(addr string) bool {
	_, domain, found := strings.Cut(addr, "@")
	return !found || strings.EqualFold(domain, o.Hostname) || strings.EqualFold(domain, "localhost")
}

func (o *Options) recipients(ctx context.Context, to []string) ([]store.NewRecipient, error) {
	if len(to) == 0 {
		return nil, refusal("the message has no recipients")
	}
	if len(to) > maxRecipients {
		return nil, refusal(fmt.Sprintf("the message has more than %d recipients", maxRecipients))
	}
	var list []store.NewRecipient
	seen := map[address.Address]bool{}
	for _, addr := range to {
		if o.here(addr) {
			if _, err := address.Parse(o.full(addr)); err != nil {
				return nil, refusal(fmt.Sprintf("%q: %v", addr, outbox.ErrAddress))
			}
			addr = o.Account.String()
		}
		a, err := o.Outbox.Recipient(ctx, addr)
		if errors.Is(err, outbox.ErrAddress) || errors.Is(err, outbox.ErrNoUser) {
			return nil, refusal(fmt.Sprintf("%s: %v", addr, err))
		}
		if err != nil {
			return nil, err
		}
		if !seen[a] {
			seen[a] = true
			list = append(list, store.NewRecipient{Address: a, Notify: store.NotifyFailure})
		}
	}
	return list, nil
}

// complete makes the header right for other servers. The message is from the account, and says
// which user of the machine it comes from. Answers go to the address that the program gave.
func (o *Options) complete(ctx context.Context, account uint64, header message.Header, who, name string, to []string) (message.Header, error) {
	var author message.Address
	if fields := header.All("From"); len(fields) > 0 {
		if list := message.ParseAddresses(fields[0].Value()); len(list) > 0 {
			author = list[0]
		}
	}
	err := outbox.ErrSender
	if author.Email != "" && len(header.All("From")) == 1 {
		err = o.Outbox.MaySendAs(ctx, account, author.Email)
	}
	if err != nil && !errors.Is(err, outbox.ErrSender) {
		return nil, err
	}

	var top strings.Builder
	rename := err != nil
	if rename {
		if author.Name != "" {
			name = author.Name
		}
		display := who + " on " + o.Hostname
		if name != "" && name != who {
			display = name + " (" + display + ")"
		}
		fmt.Fprintf(&top, "From: %s\r\n", &mail.Address{Name: display, Address: o.Account.String()})
		if _, err := address.Parse(author.Email); err == nil && !o.here(author.Email) && len(header.All("Reply-To")) == 0 {
			fmt.Fprintf(&top, "Reply-To: <%s>\r\n", author.Email)
		}
	}
	if len(header.All("To")) == 0 && len(header.All("Cc")) == 0 && len(header.All("Bcc")) == 0 {
		var list []string
		for _, addr := range to {
			list = append(list, o.full(addr))
		}
		fmt.Fprintf(&top, "To: %s\r\n", strings.Join(list, ",\r\n\t"))
	}
	done, _, err := message.ReadHeader(strings.NewReader(top.String() + "\r\n"))
	if err != nil {
		return nil, err
	}
	for _, f := range header {
		switch {
		case rename && (strings.EqualFold(f.Name, "From") || strings.EqualFold(f.Name, "Sender")):
			continue
		case (strings.EqualFold(f.Name, "To") || strings.EqualFold(f.Name, "Cc")) && !bytes.Contains(f.Raw, []byte("@")):
			// To: root
			var list []string
			for _, a := range message.ParseAddresses(f.Value()) {
				list = append(list, o.full(a.Email))
			}
			if len(list) > 0 {
				f.Raw = []byte(f.Name + ": " + strings.Join(list, ",\r\n\t") + "\r\n")
			}
		}
		done = append(done, f)
	}
	return done, nil
}

// full gives an address with its domain.
func (o *Options) full(addr string) string {
	if strings.Contains(addr, "@") {
		return addr
	}
	return addr + "@" + o.Hostname
}
