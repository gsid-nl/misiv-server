// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// answerPause is how long it takes at most before somebody gets the answer of who is away.
	answerPause = 5 * time.Second
	// answerFor is how long it is tried. After that an answer says nothing new.
	answerFor = 24 * time.Hour
	// maxRecipients is how many addresses in a message are looked at for the one of who is away.
	maxRecipients = 100
	// maxAnsweredSubject is how much of a subject is in that of the answer, in characters.
	maxAnsweredSubject = 200
)

// answerer sends the answers of people who are away (RFC 3834 and RFC 5230).
type answerer struct {
	store   *store.Store
	outbox  *outbox.Outbox
	spooler *blob.Spooler
	log     *slog.Logger
}

// run sends all answers that are waiting.
func (a *answerer) run(ctx context.Context) error {
	for {
		worked, err := a.store.AnswerOne(ctx, func(m store.MessageWhileAway) error {
			err := group.Try(func() error { return a.answer(ctx, m) })
			if err == nil || ctx.Err() != nil {
				return err
			}
			if crash := (*group.Crash)(nil); errors.As(err, &crash) || time.Since(m.ReceivedAt) > answerFor {
				a.log.Error("a message for somebody who is away gets no answer", "account", m.Account, "error", err)
				return nil // the next ones would wait for it forever
			}
			return err
		})
		if err != nil || !worked {
			return err
		}
	}
}

// answer sends the answer to a message, when it is one of a person who can have it.
func (a *answerer) answer(ctx context.Context, m store.MessageWhileAway) error {
	header, err := message.ParseHeader(m.Content)
	if err != nil {
		return nil // it was read when it came in, so this does not happen
	}
	sender, ok := answersTo(header)
	if !ok {
		return nil
	}
	own := func(addr string) (bool, error) {
		err := a.outbox.MaySendAs(ctx, m.Account, addr)
		if errors.Is(err, outbox.ErrSender) {
			return false, nil
		}
		return err == nil, err
	}
	if mine, err := own(sender); err != nil || mine {
		return err
	}
	from := ""
	for _, recipient := range recipients(header) {
		if mine, err := own(recipient); err != nil {
			return err
		} else if mine {
			from = recipient
			break
		}
	}
	if from == "" {
		return nil // a list or an address that forwards, or they are in Bcc: it is not for them alone
	}
	to, err := a.outbox.Recipient(ctx, sender)
	if errors.Is(err, outbox.ErrAddress) || errors.Is(err, outbox.ErrNoUser) {
		return nil
	} else if err != nil {
		return err
	}
	name, err := a.name(ctx, m.Account, from)
	if err != nil {
		return err
	}
	spool := a.spooler.New(1 << 62)
	defer spool.Close()
	if err := writeAnswer(spool, m.Vacation, header, message.Address{Name: name, Email: from}, sender); err != nil {
		return err
	}

	first, err := a.store.FirstAnswer(ctx, m.Account, to.String())
	if err != nil || !first {
		return err
	}
	_, err = a.outbox.Send(ctx, outbox.Message{
		// Without a sender there is never an answer to it, or a bounce.
		Account: m.Account, Recipients: []store.NewRecipient{{Address: to}}, UTF8: true, Content: spool.Reader(), Spool: spool,
	})
	if errors.Is(err, outbox.ErrTooMany) {
		a.log.Warn("somebody who is away answers too many people, the others get no answer", "account", m.Account)
		return nil
	}
	if err != nil {
		return errors.Join(err, a.store.ForgetAnswer(context.WithoutCancel(ctx), m.Account, to.String()))
	}
	a.log.Info("answered for somebody who is away", "account", m.Account, "to", to.String())
	stats.Count(stats.OutVacation, stats.DomainOf(from))
	return nil
}

// name gives the name that belongs to an address of an account.
func (a *answerer) name(ctx context.Context, account uint64, addr string) (string, error) {
	identities, err := a.store.Identities(ctx, account)
	if err != nil || len(identities) == 0 {
		return "", err
	}
	for _, i := range identities {
		if strings.EqualFold(i.Email, addr) {
			return i.Name, nil
		}
	}
	return identities[0].Name, nil
}

// answersTo gives who gets an answer to a message. ok is false when nobody does: it came from a
// program or a list, or it does not want one.
func answersTo(header message.Header) (sender string, ok bool) {
	for i, f := range header {
		name, value := strings.ToLower(f.Name), strings.ToLower(strings.TrimSpace(f.Value()))
		switch name {
		case "return-path":
			if i == 0 {
				// The one of this server.
				if list := message.ParseAddresses(f.Value()); len(list) == 1 {
					sender = list[0].Email
				}
			}
		case "auto-submitted":
			if word, _, _ := strings.Cut(value, ";"); strings.TrimSpace(word) != "no" {
				return "", false
			}
		case "precedence":
			if slices.Contains([]string{"bulk", "list", "junk"}, value) {
				return "", false
			}
		case "x-auto-response-suppress":
			// From Exchange: which kinds of answers somebody does not want.
			for word := range strings.SplitSeq(value, ",") {
				if slices.Contains([]string{"all", "oof", "autoreply"}, strings.TrimSpace(word)) {
					return "", false
				}
			}
		case "list-id", "list-unsubscribe", "list-post", "list-help", "list-subscribe", "list-owner", "list-archive":
			return "", false
		}
	}
	parsed, err := address.ParseRemote(sender)
	if err != nil {
		return "", false // also when there is none: it is a bounce, or an answer
	}
	local := strings.ToLower(parsed.Local)
	if slices.Contains([]string{"mailer-daemon", "postmaster", "listserv", "majordomo", "bounce", "bounces"}, local) ||
		strings.HasPrefix(local, "owner-") || strings.HasPrefix(local, "bounce-") || strings.HasPrefix(local, "bounce+") || strings.HasPrefix(local, "bounces-") || strings.HasPrefix(local, "bounces+") ||
		strings.HasSuffix(local, "-owner") || strings.HasSuffix(local, "-request") || strings.HasSuffix(local, "-bounces") {
		return "", false
	}
	plain := strings.NewReplacer("-", "", "_", "", ".", "").Replace(local)
	return sender, !strings.HasPrefix(plain, "noreply") && !strings.HasPrefix(plain, "donotreply")
}

// recipients gives the addresses a message says it is for.
func recipients(header message.Header) (list []string) {
	for _, name := range []string{"To", "Cc", "Resent-To", "Resent-Cc"} {
		for _, f := range header.All(name) {
			for _, a := range message.ParseAddresses(f.Value()) {
				if list = append(list, a.Email); len(list) == maxRecipients {
					return list
				}
			}
		}
	}
	return list
}

// writeAnswer writes the answer to the message with this header.
func writeAnswer(to io.Writer, v store.Vacation, header message.Header, from message.Address, sender string) error {
	w := bufio.NewWriter(to)
	field := func(name, value string) { message.WriteField(w, name, " "+value) }
	if from.Name != "" {
		field("From", message.FormatPhrase(from.Name)+" <"+from.Email+">")
	} else {
		field("From", from.Email)
	}
	field("To", "<"+sender+">")
	field("Subject", message.FormatText(answerSubject(v, header)))
	if ids := header.MessageIDs("Message-ID"); len(ids) > 0 {
		before := header.MessageIDs("References")
		if len(before) == 0 {
			if before = header.MessageIDs("In-Reply-To"); len(before) > 1 {
				before = nil
			}
		}
		field("In-Reply-To", "<"+ids[0]+">")
		before = append(before, ids[0])
		field("References", "<"+strings.Join(before[max(0, len(before)-20):], "> <")+">")
	}
	field("Auto-Submitted", "auto-replied")
	// Exchange does not look at the one above.
	field("X-Auto-Response-Suppress", "All")
	field("MIME-Version", "1.0")

	text := ""
	switch {
	case v.Text != nil:
		text = *v.Text
	case v.HTML != nil:
		text = message.HTMLText(strings.NewReader(*v.HTML))
	default:
		text = "I am away, and I will read your message when I am back.\n"
	}
	part := func(mediaType, text string) error {
		field("Content-Type", mediaType+"; charset=utf-8")
		return message.WriteText(w, text)
	}
	if v.HTML == nil {
		if err := part("text/plain", text); err != nil {
			return err
		}
		return w.Flush()
	}
	boundary := "misiv-" + strings.ToLower(rand.Text())
	field("Content-Type", "multipart/alternative; boundary="+boundary)
	w.WriteString("\r\n--" + boundary + "\r\n")
	if err := part("text/plain", text); err != nil {
		return err
	}
	w.WriteString("\r\n--" + boundary + "\r\n")
	if err := part("text/html", *v.HTML); err != nil {
		return err
	}
	w.WriteString("\r\n--" + boundary + "--\r\n")
	return w.Flush()
}

func answerSubject(v store.Vacation, header message.Header) string {
	if v.Subject != nil && strings.TrimSpace(*v.Subject) != "" {
		return *v.Subject
	}
	subject := ""
	if fields := header.All("Subject"); len(fields) > 0 {
		subject = strings.TrimSpace(message.DecodeWords(fields[0].Value()))
	}
	if subject == "" {
		return "Automatic answer"
	}
	if runes := []rune(subject); len(runes) > maxAnsweredSubject {
		subject = string(runes[:maxAnsweredSubject]) + "..."
	}
	return "Auto: " + subject
}
