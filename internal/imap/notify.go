// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
)

// NOTIFY (RFC 5465) lets a client say what it wants to hear of, in the mailbox that is open and in
// others. It hears that also when no command is at work. That is one connection for what otherwise
// takes a connection with IDLE for every mailbox, or asking for the status of each of them.

// events are what a client wants to hear of a mailbox: new messages and those that are gone,
// changes of flags, changes of the name and of the subscription.
type events struct{ messages, flags, names, subscriptions bool }

func (e events) with(other events) events {
	return events{e.messages || other.messages, e.flags || other.flags, e.names || other.names, e.subscriptions || other.subscriptions}
}

// eventGroup is the events for some of the mailboxes. kind is the word of the RFC, and paths goes
// with SUBTREE and MAILBOXES.
type eventGroup struct {
	events
	kind  string
	paths []string
}

func (g *eventGroup) has(n *node) bool {
	switch g.kind {
	case "SUBSCRIBED":
		return n.IsSubscribed
	case "MAILBOXES":
		return slices.Contains(g.paths, n.path)
	case "SUBTREE":
		return slices.ContainsFunc(g.paths, func(path string) bool { return n.path == path || strings.HasPrefix(n.path, path+separator) })
	}
	return true
}

// notifying is what the client asked with NOTIFY.
type notifying struct {
	// selected is for the mailbox that is open. With delayed the numbers of its messages only change
	// during a command, and items is what to tell of a new message, if anything.
	selected events
	delayed  bool
	items    []item
	others   []eventGroup
	// known is what the client knows of the mailboxes, when there are others.
	known survey
}

// of gives the events for a mailbox that is not open.
func (n *notifying) of(mailbox *node) events {
	var all events
	for i := range n.others {
		if g := &n.others[i]; g.has(mailbox) {
			all = all.with(g.events)
		}
	}
	return all
}

// silent tells whether the client does not want to hear what changes in the open mailbox.
func (n *notifying) silent() bool { return n != nil && !n.selected.messages }

const (
	supportedEvents = "MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange"
	// How many groups of mailboxes there can be, and how many names in all of them.
	maxEventGroups, maxEventPaths = 100, 1000
)

func (c *conn) notify(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	if p.is("NONE") {
		if err := p.end(); err != nil {
			return "", err
		}
		c.notifying = &notifying{}
		return "", nil
	}
	if !p.is("SET") {
		p.fail("NOTIFY is followed by SET or NONE")
	}
	p.space()
	status := p.is("STATUS")
	if status {
		p.space()
	}
	n := &notifying{}
	open, paths := false, 0
	for first := true; p.err == nil && (first || p.take(' ')); first = false {
		p.need('(')
		g := eventGroup{kind: p.keyword()}
		own := false
		switch g.kind {
		case "SELECTED", "SELECTED-DELAYED":
			if open {
				p.fail("There is one mailbox that is open")
			}
			open, own, n.delayed = true, true, g.kind == "SELECTED-DELAYED"
		case "PERSONAL", "INBOXES", "SUBSCRIBED":
			// Messages can be delivered to any of them.
		case "SUBTREE", "MAILBOXES":
			p.space()
			add := func() { g.paths = append(g.paths, canonical(p.mailbox())) }
			if p.peek('(') {
				p.list(add)
			} else {
				add()
			}
		default:
			p.fail("NOTIFY does not know the mailboxes " + printable(g.kind))
		}
		p.space()
		var items []item
		g.events, items = p.events(own)
		p.need(')')
		if own {
			n.selected, n.items = g.events, items
		} else {
			n.others = append(n.others, g)
		}
		if paths += len(g.paths); p.err == nil && (len(n.others) > maxEventGroups || paths > maxEventPaths) {
			p.err = no("NOTIFICATIONOVERFLOW", "These are too many mailboxes")
		}
	}
	if err := p.end(); err != nil {
		return "", err
	}
	if slices.ContainsFunc(n.items, func(i item) bool { return i.name == "MODSEQ" }) {
		if err := c.tellModSeqs(ctx); err != nil {
			return "", err
		}
	}
	// What happened until now is as before.
	if err := c.look(ctx, true, true); err != nil {
		return "", err
	}
	c.notifying = n
	if len(n.others) == 0 {
		return "", nil
	}
	var err error
	if n.known, err = c.survey(ctx); err != nil {
		return "", err
	}
	if status {
		for _, m := range n.known.tree {
			if e := n.of(m); (e.messages || e.flags) && !c.isOpen(m) {
				c.tellCounts(m, n.known.modseqs[m.ID])
			}
		}
	}
	return "", nil
}

// events reads what a client wants to hear of some mailboxes, and for the one that is open what it
// wants to know of a new message.
func (p *parser) events(open bool) (e events, items []item) {
	if p.is("NONE") {
		return e, nil
	}
	added, expunged := false, false
	read := func() {
		switch name := p.keyword(); name {
		case "MESSAGENEW":
			added = true
			if len(p.rest) > 1 && p.rest[:2] == " (" {
				p.space()
				if items = p.items(); !open {
					p.fail("Only new messages in the open mailbox can be fetched")
				}
			}
		case "MESSAGEEXPUNGE":
			expunged = true
		case "FLAGCHANGE":
			e.flags = true
		case "MAILBOXNAME":
			e.names = true
		case "SUBSCRIPTIONCHANGE":
			e.subscriptions = true
		default:
			if p.err == nil {
				p.err = no("BADEVENT ("+supportedEvents+")", "This server does not know "+printable(name))
			}
		}
	}
	if p.peek('(') {
		p.list(read)
	} else {
		// The examples of the RFC leave out these brackets.
		for read(); p.take(' '); read() {
		}
	}
	e.messages = added
	if added != expunged || e.flags && !added {
		p.fail("MessageNew and MessageExpunge go together, and FlagChange goes with both")
	}
	if open && (e.names || e.subscriptions) {
		p.fail("The open mailbox has only events about messages")
	}
	for i := range items {
		// Nobody reads a message by this.
		items[i].sees = false
	}
	if len(items) > 0 && !slices.ContainsFunc(items, func(i item) bool { return i.name == "UID" }) {
		items = slices.Insert(items, 0, simpleItem("UID"))
	}
	return e, items
}

// listen waits for the next command. Meanwhile it tells what the client asked with NOTIFY.
func (c *conn) listen(ctx context.Context) error {
	if c.notifying == nil || c.notifying.silent() && len(c.notifying.others) == 0 {
		return nil
	}
	return c.watch(ctx, time.Now().Add(c.commandTimeout), !c.notifying.delayed, func() bool { return len(c.in.Unread()) > 0 })
}

// watch tells what changes until there is enough input, or until a time when that is not zero.
func (c *conn) watch(ctx context.Context, end time.Time, expunges bool, enough func() bool) error {
	for looked := time.Now(); !enough(); {
		now := time.Now()
		if !end.IsZero() && now.After(end) {
			c.broken = errTimeout
			return c.broken
		}
		until, wake := now.Add(c.checkEvery), true
		if c.hasChanged() {
			// A mailbox that gets a lot of mail is not looked at for every message.
			if until = looked.Add(c.pause); now.After(until) {
				if err := c.tellChanges(ctx, expunges, false); err != nil {
					return err
				}
				looked = time.Now()
				continue
			}
			wake = false
		}
		if !end.IsZero() && until.After(end) {
			until = end
		}
		if _, err := c.wait(until, wake); err != nil {
			return err
		}
		if err := c.checkUser(ctx); err != nil {
			return err
		}
	}
	return nil
}

// hasChanged tells whether something changed since tellChanges.
func (c *conn) hasChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changed || c.elsewhere
}

// tellChanges tells what changed in the open mailbox, as update does, and in the others.
func (c *conn) tellChanges(ctx context.Context, expunges, force bool) error {
	if err := c.update(ctx, expunges, force); err != nil {
		return err
	}
	c.mu.Lock()
	changed := c.elsewhere
	c.elsewhere = false
	c.mu.Unlock()
	if !changed || c.notifying == nil || len(c.notifying.others) == 0 {
		return nil
	}
	now, err := c.survey(ctx)
	if err != nil {
		return err
	}
	was := c.notifying.known
	c.notifying.known = now
	return c.tellDifference(was, now)
}

// knowOwn takes the changes that the client made itself for known, unless there are others too.
func (c *conn) knowOwn(ctx context.Context, own *store.Own) {
	if !own.Any() || c.notifying == nil || len(c.notifying.others) == 0 {
		return
	}
	// With an error it hears of its own changes, which is not wrong either.
	if now, err := c.survey(ctx); err == nil && now.steady && own.After(c.notifying.known.state) == now.state {
		c.notifying.known = now
	}
}

// survey is all mailboxes as they are at one moment.
type survey struct {
	tree    tree
	modseqs map[uint64]uint64
	state   store.State
	// steady: nothing changed while this was read.
	steady bool
}

func (c *conn) survey(ctx context.Context) (s survey, err error) {
	if s.state, err = c.Store.State(ctx, c.user.Account); err != nil {
		return s, err
	}
	if s.tree, err = c.tree(ctx); err != nil {
		return s, err
	}
	if s.modseqs, err = c.Store.HighestModSeqs(ctx, c.user.Account); err != nil {
		return s, err
	}
	after, err := c.Store.State(ctx, c.user.Account)
	s.steady = after == s.state
	return s, err
}

func (c *conn) isOpen(n *node) bool { return c.box != nil && c.box.id == n.ID }

// tellDifference tells what changed in the mailboxes that are not open.
func (c *conn) tellDifference(was, now survey) error {
	before := make(map[uint64]*node, len(was.tree))
	for _, n := range was.tree {
		before[n.ID] = n
	}
	here := make(map[uint64]bool, len(now.tree))
	for _, n := range now.tree {
		here[n.ID] = true
	}
	for _, n := range was.tree {
		if !here[n.ID] && c.notifying.of(n).names {
			c.out = append(c.out, "* LIST (\\NonExistent) \"/\" "...)
			c.out = append(c.quoteName(c.out, n.path), "\r\n"...)
		}
	}
	for _, n := range now.tree {
		old, there := before[n.ID]
		e := c.notifying.of(n)
		if there {
			e = e.with(c.notifying.of(old))
		} else {
			old = &node{Mailbox: store.Mailbox{Name: n.Name, Parent: n.Parent, UIDNext: 1}}
		}
		// Those in a mailbox with a new name are not told of.
		renamed := (old.Name != n.Name || old.Parent != n.Parent) && n.Role != store.RoleInbox
		if e.names && (!there || renamed || old.children != n.children) || e.subscriptions && old.IsSubscribed != n.IsSubscribed {
			c.startList("LIST", n, n.IsSubscribed)
			if renamed {
				c.out = append(c.quoteName(append(c.out, ` ("OLDNAME" (`...), old.path), "))"...)
			}
			c.out = append(c.out, "\r\n"...)
		}
		if c.isOpen(n) {
			continue
		}
		count := old.UIDNext != n.UIDNext || old.Total+old.Deleted != n.Total+n.Deleted
		flags := old.NotSeen != n.NotSeen || c.condstore && there && was.modseqs[n.ID] != now.modseqs[n.ID]
		if e.messages && count || e.flags && flags {
			c.tellCounts(n, now.modseqs[n.ID])
		}
		if err := c.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// tellCounts gives the STATUS of a mailbox, without being asked for that.
func (c *conn) tellCounts(n *node, modseq uint64) {
	c.out = c.quoteName(append(c.out, "* STATUS "...), n.path)
	c.out = fmt.Appendf(c.out, " (MESSAGES %d UIDNEXT %d UIDVALIDITY %d UNSEEN %d", n.Total+n.Deleted, n.UIDNext, n.UIDValidity, n.NotSeen)
	if c.condstore {
		c.out = fmt.Appendf(c.out, " HIGHESTMODSEQ %d", modseq)
	}
	c.out = append(c.out, ")\r\n"...)
}

// fetchNew tells of new messages in the open mailbox what the client asked for with NOTIFY, but not
// of those that it put there itself.
func (c *conn) fetchNew(ctx context.Context, uids uidset.Set) error {
	if c.notifying == nil || len(c.notifying.items) == 0 {
		return nil
	}
	seqs := c.box.view.seqs(uids.Without(c.box.own))
	if len(seqs) == 0 {
		return nil
	}
	has := func(name string) bool {
		return slices.ContainsFunc(c.notifying.items, func(i item) bool { return i.name == name })
	}
	_, err := c.tellMessages(ctx, seqs, c.notifying.items, has("FLAGS"), has("MODSEQ"))
	// One that cannot be read is in the log.
	if refused := (*answer)(nil); errors.As(err, &refused) {
		return nil
	}
	return err
}
