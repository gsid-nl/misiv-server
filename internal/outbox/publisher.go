// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package outbox

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// publishers is how many calls to the queue are made at one time, each with at most
	// publishTogether deliveries.
	publishers      = 4
	publishTogether = 100
	// waiting is how many deliveries can wait for that. When there are more, whoever sends
	// waits too, so the queue is not left behind.
	waiting = 10_000
	// publishTimeout is how long one call takes at most, and how long a sender waits.
	publishTimeout = 10 * time.Second
)

// publisher tells the queue about deliveries, after the sender has the answer. One that does
// not get there is not lost: the role delivery looks for those in the database.
type publisher struct {
	queue   Queue
	direct  Direct
	log     *slog.Logger
	due     chan store.Due
	closed  chan struct{}
	running sync.WaitGroup
}

func (p *publisher) start(queue Queue, direct Direct, log *slog.Logger) {
	p.queue, p.direct, p.log = queue, direct, log
	p.due, p.closed = make(chan store.Due, waiting), make(chan struct{})
	for range publishers {
		p.running.Go(p.run)
	}
}

// Close returns when the queue knows all deliveries.
func (p *publisher) Close() {
	close(p.closed)
	p.running.Wait()
}

func (p *publisher) publish(due []store.Due) {
	var timeout <-chan time.Time
	for _, d := range due {
		if p.direct != nil && time.Until(d.At) <= 0 && p.direct.Offer(d) {
			continue
		}
		select {
		case p.due <- d:
			continue
		default:
		}
		if timeout == nil {
			timeout = time.After(publishTimeout)
		}
		select {
		case p.due <- d:
		case <-timeout:
			p.log.Error("LessorMQ is too slow, so a message goes minutes later")
			return
		}
	}
}

func (p *publisher) run() {
	for {
		select {
		case d := <-p.due:
			p.send(d)
			continue
		default:
		}
		select {
		case d := <-p.due:
			p.send(d)
		case <-p.closed:
			// Whatever is there after this moment goes later.
			for {
				select {
				case d := <-p.due:
					p.send(d)
				default:
					return
				}
			}
		}
	}
}

// send sends a delivery and those that wait at the same moment.
func (p *publisher) send(first store.Due) {
	list := []store.Due{first}
	for more := true; more && len(list) < publishTogether; {
		select {
		case d := <-p.due:
			list = append(list, d)
		default:
			more = false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()
	if err := p.queue.Add(ctx, list); err != nil {
		p.log.Error("putting messages in LessorMQ failed, so they go minutes later", "count", len(list), "error", err)
	}
}
