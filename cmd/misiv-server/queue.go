// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/gsid-nl/misiv-server/internal/admin"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/queue"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// listQueue writes a line for each domain that a message waits for.
func listQueue(ctx context.Context, s *store.Store, f store.WaitingFilter, out io.Writer) error {
	const page = 500
	for after := uint64(0); ; {
		list, err := s.WaitingMessages(ctx, f, after, page)
		if err != nil {
			return err
		}
		for _, m := range list {
			for _, d := range m.Deliveries {
				if _, err := fmt.Fprintln(out, describe(m, d)); err != nil {
					return err
				}
			}
		}
		if len(list) < page {
			return nil
		}
		after = list[len(list)-1].ID
	}
}

func describe(m store.WaitingMessage, d store.WaitingDelivery) string {
	from := m.Sender
	if from == "" {
		from = "the server"
	}
	if m.ForwardedFor != "" {
		from += " through " + m.ForwardedFor
	}
	to := d.Recipients[0].Address
	if n := len(d.Recipients) - 1; n > 0 {
		to += fmt.Sprintf(" and %d more at %s", n, d.Domain)
	}
	line := fmt.Sprintf("%d of %s from %s to %s: ", m.ID, m.CreatedAt.Format("2006-01-02 15:04"), from, to)
	if d.Attempts == 0 {
		return line + "not tried yet, goes at " + d.NextAttemptAt.Format("2006-01-02 15:04")
	}
	times := "times"
	if d.Attempts == 1 {
		times = "time"
	}
	line += fmt.Sprintf("tried %d %s, again at %s", d.Attempts, times, d.NextAttemptAt.Format("2006-01-02 15:04"))
	if r := d.Recipients[0]; r.Server != "" {
		line += ". " + r.Server + ": " + r.Reply
	} else if r.Reply != "" {
		line += ". " + r.Reply
	}
	return line
}

func changeQueue(ctx context.Context, command string, s *store.Store, c config.Config, which string, out io.Writer, log *slog.Logger) error {
	f, err := admin.ParseWaiting(ctx, s, which)
	if err != nil {
		return err
	}
	var n int
	done := "removed"
	if command == "queue:remove" {
		n, err = s.RemoveWaiting(ctx, f)
	} else if done = "tried now"; c.LessorMQURL == "" {
		return errors.New("MISIV_LESSORMQ_URL is not set, so this server does not send")
	} else {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		n, err = admin.RetryWaiting(ctx, s, queue.New(c.LessorMQURL, c.LessorMQKey, log), f)
	}
	if err != nil {
		return err
	}
	messages := "messages"
	if n == 1 {
		messages = "message"
	}
	_, err = fmt.Fprintf(out, "%d %s %s\n", n, messages, done)
	return err
}
