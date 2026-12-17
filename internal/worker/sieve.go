// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// sieveActions sends what Sieve scripts want sent about a message that came in: the refusal of
// reject (RFC 5429), the answer of vacation (RFC 5230) and the notification of notify with
// mailto (RFC 5436).
type sieveActions struct {
	store   *store.Store
	outbox  *outbox.Outbox
	spooler *blob.Spooler
	filter  *sievefilter.Filter
	log     *slog.Logger
}

// run does all that is waiting.
func (a *sieveActions) run(ctx context.Context) error {
	for {
		worked, err := a.store.SieveActionOne(ctx, func(due store.SieveActionDue) error {
			err := group.Try(func() error { return a.do(ctx, due) })
			if err == nil || ctx.Err() != nil {
				return err
			}
			if crash := (*group.Crash)(nil); errors.As(err, &crash) || time.Since(due.CreatedAt) > answerFor {
				a.log.Error("what a Sieve script wants sent is not sent", "account", due.Account, "error", err)
				return nil // the next ones would wait for it forever
			}
			return err
		})
		if err != nil || !worked {
			return err
		}
	}
}

func (a *sieveActions) do(ctx context.Context, due store.SieveActionDue) error {
	var action sievefilter.Action
	if err := json.Unmarshal(due.Action, &action); err != nil {
		a.log.Error("an action of a Sieve script cannot be read", "account", due.Account, "error", err)
		return nil
	}
	header, err := message.ParseHeader(due.Content)
	if err != nil {
		return nil // it was read when it came in, so this does not happen
	}
	switch {
	case action.Reject != nil:
		return a.reject(ctx, due, action, header)
	case action.Vacation != nil:
		return a.vacation(ctx, due, action, header)
	case action.Notify != nil:
		return a.notify(ctx, due, action, header)
	}
	return nil
}

// send sends a message the spool has. A sender that is not empty gets bounces. fcc is where a
// copy goes.
func (a *sieveActions) send(ctx context.Context, account uint64, sender string, to []string, spool *blob.Spool, fcc *sieve.Fcc) error {
	var recipients []store.NewRecipient
	for _, addr := range to {
		recipient, err := a.outbox.Recipient(ctx, addr)
		if errors.Is(err, outbox.ErrAddress) || errors.Is(err, outbox.ErrNoUser) {
			continue
		} else if err != nil {
			return err
		}
		recipients = append(recipients, store.NewRecipient{Address: recipient})
	}
	if len(recipients) == 0 {
		return nil
	}
	_, err := a.outbox.Send(ctx, outbox.Message{Account: account, Sender: sender, Recipients: recipients, UTF8: true, Content: spool.Reader(), Spool: spool})
	if errors.Is(err, outbox.ErrTooMany) {
		a.log.Warn("a Sieve script sends to too many people, the others get nothing", "account", account)
		return nil
	}
	if err != nil || fcc == nil {
		return err
	}
	mailbox, err := a.filter.Mailbox(ctx, account, sieve.FileInto{Mailbox: fcc.Mailbox, Create: fcc.Create, SpecialUse: fcc.SpecialUse, MailboxID: fcc.MailboxID})
	if err != nil {
		return err
	}
	flags, keywords := sieveFlags(fcc.Flags)
	_, err = a.store.AddMessage(ctx, account, store.NewMessage{Content: spool, Mailboxes: []uint64{mailbox}, ReceivedAt: time.Now(), Flags: flags | store.Seen, Keywords: keywords})
	return err
}

// sieveFlags splits the flags of an :fcc in those every client knows and keywords.
func sieveFlags(list []string) (flags store.Flags, keywords []string) {
	known := map[string]store.Flags{`\seen`: store.Seen, `\answered`: store.Answered, `\flagged`: store.Flagged, `\draft`: store.Draft}
	for _, flag := range list {
		for word := range strings.FieldsSeq(flag) {
			if bit, ok := known[strings.ToLower(word)]; ok {
				flags |= bit
			} else if !strings.HasPrefix(word, `\`) && store.CheckKeywords([]string{word}) == nil {
				keywords = append(keywords, word)
			}
		}
	}
	return flags, keywords
}

// field writes a field of a header.
func field(w *bufio.Writer, name, value string) { message.WriteField(w, name, " "+value) }

// reject tells the sender that the message was refused, in a report (RFC 5429 and RFC 8098).
func (a *sieveActions) reject(ctx context.Context, due store.SieveActionDue, action sievefilter.Action, header message.Header) error {
	if action.Sender == "" {
		return nil // nobody to tell
	}
	spool := a.spooler.New(1 << 62)
	defer spool.Close()
	w := bufio.NewWriter(spool)
	boundary := "misiv-" + strings.ToLower(rand.Text())
	field(w, "From", "<"+action.To+">")
	field(w, "To", "<"+action.Sender+">")
	subject := "Refused"
	if fields := header.All("Subject"); len(fields) > 0 {
		subject = "Refused: " + strings.TrimSpace(message.DecodeWords(fields[0].Value()))
	}
	field(w, "Subject", message.FormatText(subject))
	if ids := header.MessageIDs("Message-ID"); len(ids) > 0 {
		field(w, "In-Reply-To", "<"+ids[0]+">")
	}
	field(w, "Auto-Submitted", "auto-replied (rejected)")
	field(w, "MIME-Version", "1.0")
	field(w, "Content-Type", "multipart/report; report-type=disposition-notification; boundary="+boundary)
	w.WriteString("\r\n--" + boundary + "\r\n")
	field(w, "Content-Type", "text/plain; charset=utf-8")
	if err := message.WriteText(w, "Your message to "+action.To+" was refused automatically:\n\n"+action.Reject.Reason+"\n"); err != nil {
		return err
	}
	w.WriteString("\r\n--" + boundary + "\r\n")
	field(w, "Content-Type", "message/disposition-notification")
	w.WriteString("\r\nReporting-UA: " + a.outbox.Hostname + "; Misiv server\r\nFinal-Recipient: rfc822; " + action.To + "\r\n")
	if ids := header.MessageIDs("Message-ID"); len(ids) > 0 {
		w.WriteString("Original-Message-ID: <" + ids[0] + ">\r\n")
	}
	w.WriteString("Disposition: automatic-action/MDN-sent-automatically; deleted\r\n")
	w.WriteString("\r\n--" + boundary + "\r\n")
	field(w, "Content-Type", "text/rfc822-headers")
	w.WriteString("\r\n")
	for _, f := range header {
		if !strings.EqualFold(f.Name, "Return-Path") {
			w.Write(f.Raw)
		}
	}
	w.WriteString("\r\n--" + boundary + "--\r\n")
	if err := w.Flush(); err != nil {
		return err
	}
	// A report gets no bounce.
	return a.send(ctx, due.Account, "", []string{action.Sender}, spool, nil)
}

// vacation sends the answer while away, once in a period to the same sender.
func (a *sieveActions) vacation(ctx context.Context, due store.SieveActionDue, action sievefilter.Action, header message.Header) error {
	v := action.Vacation
	sender, ok := answersTo(header)
	if !ok {
		return nil
	}
	own := func(addr string) (bool, error) {
		if strings.EqualFold(addr, action.To) || slices.ContainsFunc(v.Addresses, func(o string) bool { return strings.EqualFold(o, addr) }) {
			return true, nil
		}
		err := a.outbox.MaySendAs(ctx, due.Account, addr)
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
		return nil // a list, or they are in Bcc: it is not for them alone
	}
	if v.From != "" {
		if list := message.ParseAddresses(v.From); len(list) == 1 {
			if err := a.outbox.MaySendAs(ctx, due.Account, list[0].Email); err == nil {
				from = v.From
			}
		}
	}
	handle := v.Handle
	if handle == "" {
		sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%t", v.Reason, v.Subject, v.From, v.MIME))
		handle = hex.EncodeToString(sum[:])
	}
	spool := a.spooler.New(1 << 62)
	defer spool.Close()
	if err := writeSieveAnswer(spool, v, header, from, sender); err != nil {
		return err
	}
	key := sievefilter.VacationKey(handle, sender)
	first, err := a.store.FirstSieve(ctx, due.Account, key, time.Now().Add(max(v.Period, time.Second)))
	if err != nil || !first {
		return err
	}
	// Without a sender there is never an answer to it, or a bounce.
	if err := a.send(ctx, due.Account, "", []string{sender}, spool, v.Fcc); err != nil {
		return errors.Join(err, a.store.ForgetSieve(context.WithoutCancel(ctx), due.Account, key))
	}
	a.log.Info("answered for a Sieve script while away", "account", due.Account, "to", sender)
	return nil
}

// writeSieveAnswer writes the answer of vacation.
func writeSieveAnswer(to io.Writer, v *sieve.Vacation, header message.Header, from, sender string) error {
	w := bufio.NewWriter(to)
	if strings.Contains(from, "<") {
		field(w, "From", from)
	} else {
		field(w, "From", "<"+from+">")
	}
	field(w, "To", "<"+sender+">")
	subject := v.Subject
	if subject == "" {
		subject = answerSubject(store.Vacation{}, header)
	}
	field(w, "Subject", message.FormatText(subject))
	if ids := header.MessageIDs("Message-ID"); len(ids) > 0 {
		before := header.MessageIDs("References")
		field(w, "In-Reply-To", "<"+ids[0]+">")
		before = append(before, ids[0])
		field(w, "References", "<"+strings.Join(before[max(0, len(before)-20):], "> <")+">")
	}
	field(w, "Auto-Submitted", "auto-replied")
	field(w, "X-Auto-Response-Suppress", "All")
	field(w, "MIME-Version", "1.0")
	if v.MIME {
		// The reason is a MIME part with a header of its own.
		w.WriteString(strings.ReplaceAll(strings.ReplaceAll(v.Reason, "\r\n", "\n"), "\n", "\r\n"))
		if !strings.HasSuffix(v.Reason, "\n") {
			w.WriteString("\r\n")
		}
		return w.Flush()
	}
	field(w, "Content-Type", "text/plain; charset=utf-8")
	if err := message.WriteText(w, v.Reason); err != nil {
		return err
	}
	return w.Flush()
}

// notify sends a notification to a mailto: address (RFC 5436).
func (a *sieveActions) notify(ctx context.Context, due store.SieveActionDue, action sievefilter.Action, header message.Header) error {
	n := action.Notify
	for _, f := range header.All("Auto-Submitted") {
		if word, _, _ := strings.Cut(strings.ToLower(f.Value()), ";"); strings.TrimSpace(word) != "no" {
			return nil // never about an automatic message
		}
	}
	u, err := url.Parse(n.Method)
	if err != nil {
		return nil
	}
	query := u.Query()
	var to []string
	for _, part := range append([]string{u.Opaque}, query["to"]...) {
		part, _ = url.PathUnescape(part)
		for addr := range strings.SplitSeq(part, ",") {
			if addr = strings.TrimSpace(addr); addr != "" {
				to = append(to, addr)
			}
		}
	}
	from := action.To
	if n.From != "" {
		if list := message.ParseAddresses(n.From); len(list) == 1 && a.outbox.MaySendAs(ctx, due.Account, list[0].Email) == nil {
			from = list[0].Email
		}
	}
	original := ""
	if fields := header.All("Subject"); len(fields) > 0 {
		original = strings.TrimSpace(message.DecodeWords(fields[0].Value()))
	}
	sender := ""
	if fields := header.All("From"); len(fields) > 0 {
		sender = strings.TrimSpace(message.DecodeWords(fields[0].Value()))
	}
	text := n.Message
	if text == "" {
		text = "New mail from " + sender + ": " + original
	}
	subject := query.Get("subject")
	if subject == "" {
		subject = text
	}
	if runes := []rune(subject); len(runes) > maxAnsweredSubject {
		subject = string(runes[:maxAnsweredSubject]) + "..."
	}
	body := query.Get("body")
	if body == "" {
		body = text + "\n"
	}
	spool := a.spooler.New(1 << 62)
	defer spool.Close()
	w := bufio.NewWriter(spool)
	field(w, "From", "<"+from+">")
	field(w, "To", "<"+strings.Join(to, ">, <")+">")
	field(w, "Subject", message.FormatText(subject))
	field(w, "Auto-Submitted", "auto-notified")
	if n.Importance == "1" {
		field(w, "Importance", "high")
	} else if n.Importance == "3" {
		field(w, "Importance", "low")
	}
	field(w, "MIME-Version", "1.0")
	field(w, "Content-Type", "text/plain; charset=utf-8")
	if err := message.WriteText(w, body); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return a.send(ctx, due.Account, "", to, spool, n.Fcc)
}
