// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package worker is the role that does the work no client waits for.
package worker

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/filter"
	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/maildirsync"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/sievefilter"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// keepOutgoing is how long it stays known what became of a message that was sent.
const keepOutgoing = 30 * 24 * time.Hour

// movePause is how long a new message stays in the database at least.
const movePause = 3 * time.Second

// maildirPause is how far the maildirs are behind the database at most, when they keep up.
const maildirPause = time.Second

// upkeepPause is how long the upkeep of the segments waits between two runs, each of which does
// a part of the work.
const upkeepPause = 5 * time.Minute

// emptyPause is how long the mail of an account can stay after somebody removed the account.
const emptyPause = 10 * time.Second

// indexPause is how long new messages are not looked at for the index of words. A search finds them
// without it.
const indexPause = 15 * time.Second

const (
	// learnPause is how long it takes at most before a filter learns from what somebody moved.
	learnPause = 2 * time.Second
	// tellFor is how long another filter can be away without missing anything.
	tellFor = 24 * time.Hour
)

// Options are what Run needs.
type Options struct {
	Store *store.Store
	// Filter is a spam filter besides this server, which hears what people say is spam, or nil.
	Filter *filter.Client
	// Outbox and Spooler are for the answers of people who are away. Without an Outbox there are
	// none.
	Outbox  *outbox.Outbox
	Spooler *blob.Spooler
	// Hostname is the name of this server, for the messages that it writes itself.
	Hostname string
	// Maildirs keeps the maildirs with MISIV_MAIL_STORE=maildir, or is nil.
	Maildirs *maildirsync.Sync
	// Segments compacts and checks the segments with MISIV_MAIL_STORE=segments, and moves the mail
	// there that was kept as files before; or is nil.
	Segments interface {
		Upkeep(context.Context) error
		Move(context.Context) (more bool, err error)
	}
	// KeepSpamHistory is how long the spam history is kept; 0 removes all of it.
	KeepSpamHistory time.Duration
	Log             *slog.Logger
}

// Run works until the context is done. A job that fails or crashes is logged and tried again later:
// the server goes on receiving mail without it.
func Run(ctx context.Context, o Options) error {
	s, other, log := o.Store, o.Filter, o.Log
	var jobs errgroup.Group
	jobs.Go(func() error {
		// A message that is only here to be sent is gone within seconds. It is not worth a file,
		// so only what was there the last time is moved.
		last := uint64(0)
		repeat(ctx, movePause, time.Minute, func() error {
			if err := movePending(ctx, s, last); err != nil {
				return err
			}
			var err error
			last, err = s.LastPendingBlob(ctx)
			return err
		}, func(err error) {
			log.Error("moving new messages from the database to the disk failed", "error", err)
		})
		return nil
	})
	jobs.Go(func() error {
		repeat(ctx, time.Minute, time.Minute, func() error {
			lost, err := s.CheckUnsynced(ctx)
			if lost > 0 {
				log.Warn("the bytes of messages could not be written, and the messages are removed: they were not confirmed, so the senders send them again", "count", lost)
			}
			return err
		}, func(err error) {
			log.Error("checking the messages whose bytes were being written failed", "error", err)
		})
		return nil
	})
	jobs.Go(func() error {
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
	jobs.Go(func() error {
		repeat(ctx, emptyPause, time.Minute, func() error {
			for {
				if worked, err := s.EmptyRemovedAccount(ctx); err != nil || !worked {
					return err
				}
			}
		}, func(err error) {
			log.Error("removing the mail of an account that was removed failed", "error", err)
		})
		return nil
	})
	jobs.Go(func() error {
		repeat(ctx, time.Hour, time.Hour, func() error {
			_, err := s.RemoveOldOutgoing(ctx, time.Now().Add(-keepOutgoing))
			return errors.Join(err, s.RemoveOldMTASTSPolicies(ctx), s.RemoveOldTLSResults(ctx), s.RemoveOldAnswers(ctx), s.RemoveOldSieveSeen(ctx), s.RemoveOldTaken(ctx), s.RemoveOldStats(ctx),
				s.RemoveOldSpamHistory(ctx, o.KeepSpamHistory))
		}, func(err error) {
			log.Error("removing what is known of old outgoing mail failed", "error", err)
		})
		return nil
	})
	if o.Segments != nil {
		jobs.Go(func() error {
			repeat(ctx, upkeepPause, 15*time.Minute, func() error { return o.Segments.Upkeep(ctx) }, func(err error) {
				log.Error("compacting or checking the segments failed", "error", err)
			})
			return nil
		})
		jobs.Go(func() error {
			// Until the mail that was kept as files is all moved; then it does nothing.
			repeat(ctx, time.Hour, 15*time.Minute, func() error {
				for {
					if more, err := o.Segments.Move(ctx); err != nil || !more {
						return err
					}
				}
			}, func(err error) {
				log.Error("moving mail from files into segments failed", "error", err)
			})
			return nil
		})
	}
	if o.Maildirs != nil {
		jobs.Go(func() error {
			repeat(ctx, maildirPause, time.Minute, func() error { return o.Maildirs.Run(ctx) }, func(err error) {
				log.Error("bringing the maildirs up to date failed", "error", err)
			})
			return nil
		})
	}
	jobs.Go(func() error {
		repeat(ctx, time.Hour, time.Hour, func() error { return errors.Join(s.MarkHistory(ctx), s.ForgetOldHistory(ctx)) }, func(err error) {
			log.Error("removing what is known of mail that was removed long ago failed", "error", err)
		})
		return nil
	})
	if o.Outbox != nil {
		jobs.Go(func() error {
			a := sieveActions{s, o.Outbox, o.Spooler, &sievefilter.Filter{Store: s, Log: log}, log}
			repeat(ctx, answerPause, time.Minute, func() error { return a.run(ctx) }, func(err error) {
				log.Error("sending what a Sieve script wants sent failed", "error", err)
			})
			return nil
		})
		jobs.Go(func() error {
			a := answerer{s, o.Outbox, o.Spooler, log}
			repeat(ctx, answerPause, time.Minute, func() error { return a.run(ctx) }, func(err error) {
				log.Error("answering for somebody who is away failed", "error", err)
			})
			return nil
		})
	}
	jobs.Go(func() error {
		q := quotaWarner{s, o.Spooler, o.Hostname, log, time.Now}
		repeat(ctx, quotaPause, quotaPause, func() error { return q.run(ctx) }, func(err error) {
			log.Error("telling people that their mailbox is almost full failed", "error", err)
		})
		return nil
	})
	jobs.Go(func() error {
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
	jobs.Go(func() error {
		repeat(ctx, learnPause, time.Minute, func() error {
			for {
				learned, err := s.Learn(ctx, other != nil)
				switch learned {
				case store.LearnedSpam:
					stats.Count(stats.LearnedSpam)
				case store.LearnedHam:
					stats.Count(stats.LearnedHam)
				}
				if err != nil || learned == store.LearnedNothing {
					return err
				}
			}
		}, func(err error) {
			log.Error("learning what is spam failed", "error", err)
		})
		return nil
	})
	if other != nil {
		jobs.Go(func() error {
			repeat(ctx, learnPause, time.Minute, func() error {
				for {
					if told, err := s.TellLesson(ctx, func(l store.Lesson) error { return teach(ctx, other, l, log) }); err != nil || !told {
						return err
					}
				}
			}, func(err error) {
				log.Warn("the other spam filter cannot be told what is spam, it is tried again", "error", err)
			})
			return nil
		})
	}
	jobs.Go(func() error {
		indexer := s.NewIndexer(func(err error) {
			log.Error("a message cannot be read, the search does not find all of it", "error", err)
		})
		repeat(ctx, indexPause, time.Minute, func() error { return indexer.Run(ctx) }, func(err error) {
			log.Error("making the index of words failed, searching is slower without it", "error", err)
		})
		return nil
	})
	jobs.Go(func() error {
		if err := group.Try(func() error { return readOldMessages(ctx, s, log) }); err != nil && ctx.Err() == nil {
			log.Error("reading older messages again for the search failed, until the next start they are not found by everything", "error", err)
		}
		return nil
	})
	return jobs.Wait()
}

// teach tells another filter that a message is spam, or that it is not. After a day it is too
// late: what people said next would wait for it forever.
func teach(ctx context.Context, other *filter.Client, l store.Lesson, log *slog.Logger) error {
	err := group.Try(func() error { return other.Learn(ctx, l.Account, l.Spam, l.Content, l.Size) })
	if err == nil || !errors.Is(err, filter.ErrNotLearned) && time.Since(l.At) < tellFor {
		return err
	}
	log.Warn("the other spam filter did not learn from a message", "spam", l.Spam, "account", l.Account, "blob", l.Blob.String(), "error", err)
	return nil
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
		if err := group.Try(job); err != nil && ctx.Err() == nil {
			failed(err)
			timer.Reset(pauseAfterError)
		} else {
			timer.Reset(pause)
		}
	}
}

func movePending(ctx context.Context, s *store.Store, last uint64) error {
	for {
		if moved, err := s.MovePendingBlobs(ctx, last); err != nil || moved == 0 {
			return err
		}
	}
}

// readOldMessages does the work that is left once by an upgrade of the server.
func readOldMessages(ctx context.Context, s *store.Store, log *slog.Logger) error {
	var after blob.ID
	for start := time.Now(); ; {
		last, done, err := s.ReadOldMessages(ctx, after)
		if crash := (*group.Crash)(nil); errors.As(err, &crash) && last != after {
			log.Error("an older message cannot be read, the search does not find all of it", "error", err)
			err = nil
		}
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
