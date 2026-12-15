// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package worker is the role that does the work no client waits for.
package worker

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// Run works until the context is done. A job that fails is logged and tried again later:
// the server goes on receiving mail without it.
func Run(ctx context.Context, s *store.Store, log *slog.Logger) error {
	var group errgroup.Group
	group.Go(func() error {
		repeat(ctx, time.Second, time.Minute, func() error { return movePending(ctx, s) }, func(err error) {
			log.Error("moving new messages from the database to the disk failed", "error", err)
		})
		return nil
	})
	group.Go(func() error {
		repeat(ctx, time.Hour, time.Hour, func() error {
			removed, err := s.RemoveUnusedBlobs(ctx)
			if removed > 0 {
				log.Info("unused messages removed from the disk", "count", removed)
			}
			return err
		}, func(err error) {
			log.Error("removing unused messages from the disk failed", "error", err)
		})
		return nil
	})
	group.Go(func() error {
		// All of them in a bit more than a day. A server that restarts often gets to every part
		// as well, because it starts with another one.
		part := byte(rand.N(256))
		repeat(ctx, 5*time.Minute, time.Hour, func() error {
			adopted, err := s.AdoptBlobs(ctx, part)
			if adopted > 0 {
				log.Warn("messages on the disk that are not in the database: they are removed after a day", "count", adopted)
			}
			if err == nil {
				part++
			}
			return err
		}, func(err error) {
			log.Error("looking for messages that are not in the database failed", "error", err)
		})
		return nil
	})
	group.Go(func() error {
		if err := readOldMessages(ctx, s, log); err != nil && ctx.Err() == nil {
			log.Error("reading older messages again for the search failed, until the next start they are not found by everything", "error", err)
		}
		return nil
	})
	return group.Wait()
}

// repeat runs a job now and then with a pause after each run, a longer one after an error.
func repeat(ctx context.Context, pause, pauseAfterError time.Duration, job func() error, failed func(error)) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := job(); err != nil && ctx.Err() == nil {
			failed(err)
			timer.Reset(pauseAfterError)
		} else {
			timer.Reset(pause)
		}
	}
}

func movePending(ctx context.Context, s *store.Store) error {
	for {
		if moved, err := s.MovePendingBlobs(ctx); err != nil || moved == 0 {
			return err
		}
	}
}

// readOldMessages does the work that is left once by an upgrade of the server.
func readOldMessages(ctx context.Context, s *store.Store, log *slog.Logger) error {
	var after blob.ID
	for start := time.Now(); ; {
		last, done, err := s.ReadOldMessages(ctx, after)
		if err != nil {
			return err
		}
		if done {
			if after != (blob.ID{}) {
				log.Info("older messages read again for the search", "seconds", int(time.Since(start).Seconds()))
			}
			return nil
		}
		after = last
	}
}
