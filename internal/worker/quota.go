// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package worker

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// quotaPause is how long it takes at most before somebody hears that their mailbox is almost full.
const quotaPause = 5 * time.Minute

// quotaWarner tells people that their mailbox is 80% or 95% full, with a message in their Inbox.
type quotaWarner struct {
	store    *store.Store
	spooler  *blob.Spooler
	hostname string
	log      *slog.Logger
	now      func() time.Time
}

func (q *quotaWarner) run(ctx context.Context) error {
	const most = 100
	for {
		list, err := q.store.QuotaWarnings(ctx, most)
		if err != nil {
			return err
		}
		for _, w := range list {
			if w.Level > w.Told {
				if err := q.warn(ctx, w); err != nil {
					return err
				}
			}
			if err := q.store.QuotaWarned(ctx, w.Account, w.Level); err != nil {
				return err
			}
		}
		if len(list) < most {
			return nil
		}
	}
}

func (q *quotaWarner) warn(ctx context.Context, w store.QuotaWarning) error {
	spool := q.spooler.New(1 << 62)
	defer spool.Close()
	now := q.now()
	if err := writeQuotaWarning(spool, w, q.hostname, now); err != nil {
		return err
	}
	// The quota is not looked at: it says that the mailbox is full.
	if _, err := q.store.Deliver(ctx, store.Route{Accounts: []uint64{w.Account}, Trusted: true}, store.RoleInbox, spool, now, nil); err != nil {
		return err
	}
	q.log.Info("told that the mailbox is almost full", "account", w.Account, "percent", w.Level)
	return nil
}

// writeQuotaWarning writes the message that tells that a mailbox is almost full.
func writeQuotaWarning(to io.Writer, w store.QuotaWarning, hostname string, now time.Time) error {
	b := bufio.NewWriter(to)
	field := func(name, value string) { message.WriteField(b, name, " "+value) }
	field("Date", now.Format(time.RFC1123Z))
	field("From", "Mail server <postmaster@"+hostname+">")
	field("To", "<"+w.Address.String()+">")
	field("Subject", fmt.Sprintf("Your mailbox is %d%% full", w.Level))
	field("Message-ID", "<"+strings.ToLower(rand.Text())+"@"+hostname+">")
	field("Auto-Submitted", "auto-generated")
	field("MIME-Version", "1.0")
	field("Content-Type", "text/plain; charset=utf-8")
	text := fmt.Sprintf("Your mailbox %s is %d%% full: it has %s of %s.\n\n"+
		"Delete or archive old mail, or ask your provider for more space. When it is full, new mail is refused.\n",
		w.Address, w.Level, megabytes(w.Used), megabytes(w.Quota))
	if err := message.WriteText(b, text); err != nil {
		return err
	}
	return b.Flush()
}

// megabytes writes a size for people.
func megabytes(n int64) string {
	const mb = 1 << 20
	if n >= 10*1024*mb {
		return fmt.Sprintf("%d GB", n/(1024*mb))
	}
	if n >= 1024*mb {
		return fmt.Sprintf("%.1f GB", float64(n)/(1024*mb))
	}
	return fmt.Sprintf("%d MB", (n+mb/2)/mb)
}
