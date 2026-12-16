// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/webpush"
)

const (
	// pushEvery is how often the server looks for devices to tell something.
	pushEvery = time.Second
	// pushAfterError is how long it waits when that went wrong.
	pushAfterError = 10 * time.Second
	// pushesAtOnce is how many devices get a message at one time.
	pushesAtOnce = 100
	// pushLease is how long a server has for one, with time to spare.
	pushLease = time.Minute
	// A device gets no more than one message in pushPause, with all that changed meanwhile.
	pushPause = 3 * time.Second
	// What takes long is done less often: there is a pause of at least pushRest times as long. So
	// very many devices are not all that the database does, and a slow push service does not keep
	// the others waiting.
	pushRest = 10
	// pushKeep is how long a push service keeps a message for a device that is off. Some refuse
	// more than four weeks.
	pushKeep = 7 * 24 * time.Hour
	// After an error it is tried again later and later, from firstPushRetry to lastPushRetry.
	firstPushRetry = 30 * time.Second
	lastPushRetry  = time.Hour
	// cleanEvery is how often devices are removed whose time is over.
	cleanEvery = time.Minute
)

// Pusher tells devices that something changed in their account, through their push service
// (RFC 8620, section 7.2). It finds them in the database, so it does not matter which server made
// the change, and several servers can do this together.
type Pusher struct {
	Store  *store.Store
	Client *webpush.Client
	Log    *slog.Logger
}

// Run works until the context is done.
func (p *Pusher) Run(ctx context.Context) error {
	slots := make(chan struct{}, pushesAtOnce)
	var sending sync.WaitGroup
	defer sending.Wait()
	var cleaned time.Time
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		select {
		case slots <- struct{}{}:
			<-slots
		case <-ctx.Done():
			return nil
		}
		start, more := time.Now(), false
		err := group.Try(func() (err error) {
			if start.Sub(cleaned) >= cleanEvery {
				if err := p.Store.RemoveOldPushSubscriptions(ctx); err != nil {
					return err
				}
				cleaned = start
			}
			more, err = p.round(ctx, slots, &sending)
			return err
		})
		pause := max(pushEvery, pushRest*time.Since(start))
		if err != nil && ctx.Err() == nil {
			p.Log.Error("looking for devices to push to failed", "error", err)
			pause = pushAfterError
		} else if more {
			pause = 0
		}
		timer.Reset(pause)
	}
}

// round starts the messages that have to go now, as far as there are slots, and tells whether
// there can be more. There is at least one slot.
func (p *Pusher) round(ctx context.Context, slots chan struct{}, sending *sync.WaitGroup) (more bool, err error) {
	free := cap(slots) - len(slots)
	list, err := p.Store.TakePushSubscriptions(ctx, free, pushLease)
	if err != nil {
		return false, err
	}
	for _, s := range list {
		slots <- struct{}{}
		sending.Go(func() {
			defer func() { <-slots }()
			// What is started is finished, also when the server stops.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pushLease/2)
			defer cancel()
			if err := group.Try(func() error { return p.push(ctx, s) }); err != nil {
				err = errors.Join(err, p.Store.PushFailed(ctx, s.ID, nextPushRetry(s)))
				p.Log.Error("telling a device about changes failed", "account", s.Account, "device", formatID(devicePrefix, s.ID), "error", err)
			}
		})
	}
	return len(list) == free, nil
}

// push gives one device what it has to get.
func (p *Pusher) push(ctx context.Context, s store.PushSubscription) error {
	m := webpush.Message{Keep: min(time.Until(s.ExpiresAt), pushKeep)}
	told := s.Told
	if s.Verified {
		now, kinds, err := p.Store.ChangedSince(ctx, s.Account, store.State{ModSeq: s.Told})
		if isNotFound(err) { // the account was just removed
			return nil
		}
		if err != nil {
			return err
		}
		told = now.ModSeq
		types := changedTypes(kinds, s.Types == nil, s.Types)
		if len(types) == 0 {
			return p.Store.PushSent(ctx, s.ID, told, 0)
		}
		m.Content = encode(stateChange(s.Account, types, now))
		m.Urgent = slices.Contains(types, "EmailDelivery")
		m.Topic = topic(types)
	} else {
		m.Content = encode(object{"@type": "PushVerification", "pushSubscriptionId": formatID(devicePrefix, s.ID), "verificationCode": s.Code})
	}
	start := time.Now()
	err := p.Client.Send(ctx, s.URL, s.Keys, m)
	if err == nil {
		return p.Store.PushSent(ctx, s.ID, told, max(pushPause, pushRest*time.Since(start)))
	}
	p.Log.Info("a push service did not take a message", "account", s.Account, "device", formatID(devicePrefix, s.ID), "host", webpush.Host(s.URL),
		"verified", s.Verified, "failures", s.Failures+1, "error", err)
	if errors.Is(err, webpush.ErrGone) {
		if err := p.Store.DestroyPushSubscription(ctx, s.Account, s.ID); !isNotFound(err) {
			return err
		}
		return nil
	}
	pause := nextPushRetry(s)
	if refused := (*webpush.RefusedError)(nil); errors.As(err, &refused) {
		pause = max(pause, min(refused.After, 24*time.Hour))
	}
	return p.Store.PushFailed(ctx, s.ID, pause)
}

// nextPushRetry gives how long to wait after one more failure.
func nextPushRetry(s store.PushSubscription) time.Duration {
	return min(firstPushRetry<<min(s.Failures, 10), lastPushRetry)
}

// topic is the same for messages about the same types: the last one says all that the others do, so
// a device that was off does not need those.
func topic(types []string) string {
	letters := 0
	for i, t := range typeNames {
		if slices.Contains(types, t.name) {
			letters |= 1 << i
		}
	}
	return fmt.Sprintf("changed-%x", letters)
}
