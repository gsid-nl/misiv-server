// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxReturned is the size of the largest message that goes back whole with a report. Of a
// larger one it is only the header.
const maxReturned = 50 << 10

// reported is a recipient in a report. action is the one of RFC 3464.
type reported struct {
	outcome
	action string
}

// report writes a message to the sender of another one about what became of that (RFC 3464).
func (d *deliverer) report(w *item, list []reported, now time.Time) (*store.NewOutgoing, error) {
	to, err := address.ParseRemote(w.Sender)
	if err != nil {
		return nil, err
	}
	if w.ForwardedFor != "" {
		list = forwarded(w, list)
	}
	spool := d.Spooler.New(1 << 62)
	if err := d.writeReport(spool, w, to, list, now); err != nil {
		spool.Close()
		return nil, err
	}
	return &store.NewOutgoing{
		Content: spool, Flags: store.EightBit | w.Flags&store.SMTPUTF8,
		// A report about a report would go round for ever.
		Recipients: []store.NewRecipient{{Address: to}},
	}, nil
}

// forwarded gives what the sender of a forwarded message may know: that the address they wrote
// to did not get it. To where that forwards its mail is nobody's business.
func forwarded(w *item, list []reported) []reported {
	r := list[0]
	for _, other := range list[1:] {
		// The worst news counts.
		if other.action == "failed" && r.action != "failed" {
			r = other
		}
	}
	r.Address, r.Original, r.server = w.ForwardedFor, "", ""
	r.reply.Text = "The address forwards its mail, and the next server did not take this message"
	return []reported{r}
}

func (d *deliverer) writeReport(out io.Writer, w *item, to address.Address, list []reported, now time.Time) error {
	subject, introduction := "Your message was delivered", "Your message was delivered to:"
	for _, r := range list {
		// The worst news counts.
		if r.action == "failed" {
			subject, introduction = "Your message was not delivered", "Your message was not delivered to everybody. What became of it:"
			break
		}
		if r.action == "delayed" {
			subject, introduction = "Your message is not delivered yet", "Your message is late. You do not have to send it again: the server goes on trying."
		}
	}
	date := now.Format("Mon, 02 Jan 2006 15:04:05 -0700")
	boundary := strings.ToLower(rand.Text())
	var text strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&text, format+"\r\n", args...) }

	line("From: Mail server <mailer-daemon@%s>", d.Hostname)
	line("To: <%s>", to)
	line("Subject: %s", subject)
	line("Date: %s", date)
	line("Message-ID: <%s@%s>", strings.ToLower(rand.Text()), d.Hostname)
	if original := d.messageID(w); original != "" {
		line("In-Reply-To: <%s>", original)
		line("References: <%s>", original)
	}
	line("Auto-Submitted: auto-replied")
	line("MIME-Version: 1.0")
	line("Content-Type: multipart/report; report-type=delivery-status;\r\n\tboundary=\"%s\"", boundary)
	line("")

	line("--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n", boundary)
	line("This is the mail server %s.\r\n\r\n%s\r\n", d.Hostname, introduction)
	for _, r := range list {
		line("  %s: %s", r.Address, map[string]string{
			"failed": "not delivered", "delivered": "delivered", "delayed": "not delivered yet", "relayed": "handed to the next server, which does not report about it",
		}[r.action])
		if r.action != "delivered" {
			said := "The reason"
			if r.server != "" {
				said = "The answer of " + r.server
			}
			line("%s", wrap(said+": "+r.reply.String(), "    "))
		}
		line("")
	}

	line("--%s\r\nContent-Type: message/delivery-status\r\n", boundary)
	line("Reporting-MTA: dns; %s", d.Hostname)
	if w.EnvelopeID != "" {
		line("Original-Envelope-Id: %s", w.EnvelopeID)
	}
	line("Arrival-Date: %s", w.CreatedAt.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	for _, r := range list {
		line("")
		if r.Original != "" {
			line("Original-Recipient: %s", r.Original)
		}
		line("Final-Recipient: rfc822; %s", r.Address)
		line("Action: %s", r.action)
		line("Status: %s", status(r.reply))
		if r.server != "" && !w.Local {
			line("Remote-MTA: dns; %s", r.server)
			line("Diagnostic-Code: smtp; %s", r.reply)
		}
		line("Last-Attempt-Date: %s", date)
		if r.action == "delayed" {
			line("Will-Retry-Until: %s", w.CreatedAt.Add(giveUpAfter).Format("Mon, 02 Jan 2006 15:04:05 -0700"))
		}
	}
	line("")

	returned := "message/rfc822"
	if w.Size > maxReturned || w.Flags&store.HeaderOnly != 0 || list[0].action != "failed" {
		returned = "text/rfc822-headers"
	}
	line("--%s\r\nContent-Type: %s\r\nContent-Transfer-Encoding: 8bit\r\n", boundary, returned)
	if _, err := io.WriteString(out, text.String()); err != nil {
		return err
	}
	content, err := d.open(w)
	if err != nil {
		return err
	}
	defer content.Close()
	if returned == "message/rfc822" {
		_, err = io.Copy(out, content)
	} else {
		var header message.Header
		if header, err = message.ParseHeader(content); err == nil {
			for _, f := range header {
				if _, err = out.Write(f.Raw); err != nil {
					break
				}
			}
		}
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "\r\n--%s--\r\n", boundary)
	return err
}

// messageID gives the ID of the message a report is about, so a mail client shows them
// together.
func (d *deliverer) messageID(w *item) string {
	content, err := d.open(w)
	if err != nil {
		return ""
	}
	defer content.Close()
	header, err := message.ParseHeader(content)
	if err != nil {
		return ""
	}
	if fields := header.All("Message-ID"); len(fields) > 0 {
		if ids := message.ParseMessageIDs(fields[0].Value()); len(ids) > 0 {
			return ids[0]
		}
	}
	return ""
}

// status gives the code of RFC 3463, which not every server has in its answers.
func status(r smtpout.Reply) string {
	if r.Enhanced != "" {
		return r.Enhanced
	}
	return fmt.Sprintf("%d.0.0", r.Code/100)
}

// wrap writes a text on lines of at most 76 characters, where it has spaces.
func wrap(text, indent string) string {
	var out strings.Builder
	width := 0
	for word := range strings.FieldsSeq(text) {
		if width == 0 || width+1+len(word) > 76 {
			if width > 0 {
				out.WriteString("\r\n")
			}
			out.WriteString(indent)
			width = len(indent)
		} else {
			out.WriteByte(' ')
			width++
		}
		out.WriteString(word)
		width += len(word)
	}
	return out.String()
}
