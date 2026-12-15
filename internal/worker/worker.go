// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package worker is the role that does the work no client waits for.
package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const interval = time.Hour

// Run works until the context is done. A job that fails is logged and tried again an hour
// later: the server goes on receiving mail without it.
func Run(ctx context.Context, s *store.Store, log *slog.Logger) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		removed, err := s.RemoveUnusedBlobs(ctx)
		if err != nil && ctx.Err() == nil {
			log.Error("removing unused messages from the disk failed", "error", err)
		}
		if removed > 0 {
			log.Info("unused messages removed from the disk", "count", removed)
		}
		timer.Reset(interval)
	}
}
