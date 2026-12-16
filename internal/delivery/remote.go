// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package delivery

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gsid-nl/misiv-server/internal/group"
	"github.com/gsid-nl/misiv-server/internal/mx"
	"github.com/gsid-nl/misiv-server/internal/smtpout"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxRecipients is how many recipients a message has at most for a server: every server
// takes that many (RFC 5321, 4.5.3.1.8).
const maxRecipients = 100

// destination is a domain, or the relay, that gets mail now. Its fields are locked by
// deliverer.mu.
type destination struct {
	name string
	// waiting has room for everything in hand, so adding to it never waits.
	waiting chan *item
	// senders is how many goroutines send to it, idle how many of those wait for work, and
	// held how many items it has.
	senders, idle, held int
	// downUntil: it did not answer, for the reason in down.
	downUntil time.Time
	down      *mx.Error
}

// enqueue adds a delivery to those of its destination. It returns false when that has too
// many.
func (d *deliverer) enqueue(w *item) bool {
	name := w.Domain
	if d.OneDestination {
		name = ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	to := d.destinations[name]
	if to == nil {
		to = &destination{name: name, waiting: make(chan *item, d.AtOnce)}
		d.destinations[name] = to
	}
	if limit := max(d.AtOnce/4, 1); to.held >= limit && !d.OneDestination {
		return false
	}
	to.held++
	d.inHand[w] = struct{}{}
	d.running.Add(1)
	to.waiting <- w
	if len(to.waiting) > to.idle && to.senders < d.PerDestination {
		to.senders++
		go d.serve(to)
	}
	return true
}

// next gives a sender its next delivery, or nil after a while without any: then the sender
// must end.
func (d *deliverer) next(to *destination, connected bool) *item {
	d.mu.Lock()
	select {
	case w := <-to.waiting:
		d.mu.Unlock()
		return w
	default:
	}
	if !connected {
		d.end(to)
		d.mu.Unlock()
		return nil
	}
	to.idle++
	d.mu.Unlock()
	timer := time.NewTimer(keepOpen)
	defer timer.Stop()
	var w *item
	select {
	case w = <-to.waiting:
	case <-timer.C:
	case <-d.stopping:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if to.idle--; w == nil {
		// Something may have come in since.
		select {
		case w = <-to.waiting:
		default:
			d.end(to)
		}
	}
	return w
}

// end is for a sender that stops. The last one takes the destination with it, unless that
// has to be left alone for a while.
func (d *deliverer) end(to *destination) {
	if to.senders--; to.senders > 0 {
		return
	}
	if rest := time.Until(to.downUntil); rest > 0 {
		time.AfterFunc(rest, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if to.senders == 0 && d.destinations[to.name] == to {
				delete(d.destinations, to.name)
			}
		})
		return
	}
	delete(d.destinations, to.name)
}

// serve sends what waits for a destination over one connection at a time.
func (d *deliverer) serve(to *destination) {
	var connection *mx.Connection
	// anyway: the encryption of the connection may not be what the domain asks for.
	sent, anyway := 0, false
	hangUp := func() {
		if connection != nil {
			connection.Close()
		}
		connection, sent = nil, 0
	}
	defer hangUp()
	for {
		w := d.next(to, connection != nil)
		if w == nil {
			return
		}
		d.mu.Lock()
		to.held--
		down := to.down
		if time.Now().After(to.downUntil) {
			down = nil
		}
		d.mu.Unlock()
		if d.closing() {
			d.putBack(w)
			continue
		}
		if d.removed(w) {
			continue
		}
		wantsAnyway := w.Flags&store.AnyEncryption != 0
		if down != nil && !(wantsAnyway && down.Encryption()) {
			d.finish(w, whole(w, down.Reply, down.Host), false)
			continue
		}
		if connection != nil && (!connection.Usable() || sent >= perConnection || anyway && !wantsAnyway) {
			hangUp()
		}
		var outcomes []outcome
		err := group.Try(func() (err error) {
			for try := 1; ; try++ {
				reused := connection != nil
				if !reused {
					connect := d.Connector.Connect
					if anyway = wantsAnyway; anyway {
						connect = d.Connector.ConnectAnyway
					}
					if connection, err = connect(d.ctx, w.Domain); err != nil {
						return err
					}
				}
				sent++
				var answered bool
				if outcomes, answered, err = d.send(connection, w); err != nil {
					hangUp()
				}
				// The server closed the connection since the last message: no reason to wait.
				if !reused || answered || !errors.Is(err, smtpout.ErrNotSent) || try > 1 {
					return err
				}
			}
		})
		if crash := (*group.Crash)(nil); errors.As(err, &crash) {
			d.Log.Error("sending a message failed on this server, it is tried again", "id", w.Outgoing, "error", err)
			hangUp()
			outcomes = whole(w, ownFault, "")
		}
		if d.ctx.Err() != nil && err != nil {
			d.putBack(w)
			continue
		}
		var refused *mx.Error
		if errors.As(err, &refused) {
			if !refused.Permanent() {
				d.mu.Lock()
				to.down, to.downUntil = refused, time.Now().Add(downFor)
				d.mu.Unlock()
			}
			outcomes = whole(w, refused.Reply, refused.Host)
		}
		dsn := false
		if connection != nil {
			_, dsn = connection.Extension("DSN")
		}
		d.finish(w, outcomes, dsn)
	}
}

// removed lets go of a delivery that the administrator took out of the queue while it waited
// for its turn.
func (d *deliverer) removed(w *item) bool {
	if time.Since(w.since) < readAgainAfter {
		return false
	}
	if waits, err := d.Store.Waits(d.ctx, w.ID); err != nil || waits {
		return false
	}
	d.done([]job{w.job})
	d.release(w)
	return true
}

// closing tells whether the server stops, so nothing new is begun.
func (d *deliverer) closing() bool {
	select {
	case <-d.stopping:
		return true
	default:
		return false
	}
}

// putBack gives a delivery to another server, or to this one when it starts again.
func (d *deliverer) putBack(w *item) {
	d.again(w.job, 0)
	d.release(w)
}

// send hands a message to a server. answered tells whether the server said anything about
// it. An error means that the connection is of no use any more.
func (d *deliverer) send(connection *mx.Connection, w *item) (outcomes []outcome, answered bool, err error) {
	encrypted := connection.Encrypted()
	for recipients := range slices.Chunk(w.Recipients, maxRecipients) {
		to := make([]smtpout.Recipient, len(recipients))
		for i, r := range recipients {
			to[i] = smtpout.Recipient{Address: r.Address, Notify: notifyText(r.Notify), Original: r.Original}
		}
		// After an error there is nothing to send the others over.
		replies := make([]smtpout.Reply, len(recipients))
		if err == nil {
			replies, err = connection.Send(d.message(w), to)
		}
		for i, reply := range replies {
			if answered = answered || reply.Code != 0; reply.Code == 0 {
				reply = smtpout.Reply{Code: 450, Enhanced: "4.4.2", Text: fmt.Sprint(err)}
			}
			outcomes = append(outcomes, outcome{Recipient: recipients[i], reply: reply, server: connection.Host, encrypted: encrypted})
		}
	}
	return outcomes, answered, err
}

// notifyText is for a server that writes the bounces itself from here on. What is usual is
// left out.
func notifyText(n store.Notify) string {
	if n == store.NotifyFailure {
		return ""
	}
	text := ""
	for _, kind := range []struct {
		bit  store.Notify
		name string
	}{{store.NotifySuccess, "SUCCESS"}, {store.NotifyFailure, "FAILURE"}, {store.NotifyDelay, "DELAY"}} {
		if n&kind.bit != 0 {
			text += "," + kind.name
		}
	}
	if text == "" {
		return "NEVER"
	}
	return text[1:]
}
