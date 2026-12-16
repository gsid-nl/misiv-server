// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func (c *conn) tree(ctx context.Context) (tree, error) {
	mailboxes, err := c.Store.Mailboxes(ctx, c.user.Account)
	return newTree(mailboxes), err
}

var errNoMailbox = no("NONEXISTENT", "There is no such mailbox")

// find gives the mailbox with a name, or errNoMailbox.
func (c *conn) find(ctx context.Context, path string) (*node, error) {
	t, err := c.tree(ctx)
	if err != nil {
		return nil, err
	}
	n := t.find(path)
	if n == nil {
		return nil, errNoMailbox
	}
	return n, nil
}

// listing is what LIST was asked for (RFC 5258, RFC 5819, RFC 6154).
type listing struct {
	patterns []string
	// Which mailboxes. recursive also gives those that only have subscribed ones in them.
	subscribed, special, recursive bool
	// What to tell of each.
	tellSubscribed bool
	status         *statusItems
	// old is for LSUB.
	old bool
}

func (c *conn) list(ctx context.Context, p *parser, _ string) (string, error) {
	var l listing
	p.space()
	if p.peek('(') {
		p.list(func() {
			switch option := p.keyword(); option {
			case "SUBSCRIBED":
				l.subscribed, l.tellSubscribed = true, true
			case "SPECIAL-USE":
				l.special = true
			case "RECURSIVEMATCH":
				l.recursive = true
			case "REMOTE":
			default:
				p.fail("LIST does not know " + option)
			}
		})
		if l.recursive && !l.subscribed {
			p.fail("RECURSIVEMATCH needs SUBSCRIBED")
		}
		p.space()
	}
	reference := p.mailbox()
	p.space()
	extended := p.peek('(')
	if extended {
		p.list(func() { l.patterns = append(l.patterns, p.pattern()) })
	} else {
		l.patterns = []string{p.pattern()}
	}
	if p.take(' ') {
		if !p.is("RETURN") {
			p.fail("Expected RETURN")
		}
		p.space()
		p.list(func() {
			switch option := p.keyword(); option {
			case "SUBSCRIBED":
				l.tellSubscribed = true
			case "CHILDREN", "SPECIAL-USE":
				// Those are always told.
			case "STATUS":
				p.space()
				l.status = p.statusItems()
			default:
				p.fail("LIST cannot return " + option)
			}
		})
	}
	if err := p.end(); err != nil {
		return "", err
	}
	if !extended && l.patterns[0] == "" {
		// Only asks for the separator.
		c.out = append(c.out, "* LIST (\\Noselect) \"/\" \"\"\r\n"...)
		return "", nil
	}
	for i := range l.patterns {
		l.patterns[i] = reference + l.patterns[i]
	}
	return "", c.tell(ctx, l)
}

func (c *conn) listSubscribed(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	reference := p.mailbox()
	p.space()
	pattern := p.pattern()
	if err := p.end(); err != nil {
		return "", err
	}
	return "", c.tell(ctx, listing{patterns: []string{reference + pattern}, subscribed: true, recursive: true, old: true})
}

// tell lists mailboxes.
func (c *conn) tell(ctx context.Context, l listing) error {
	t, err := c.tree(ctx)
	if err != nil {
		return err
	}
	fits := func(n *node) bool {
		return slices.ContainsFunc(l.patterns, func(pattern string) bool { return matches(pattern, n.path) })
	}
	selected := func(n *node) bool {
		return (!l.subscribed || n.IsSubscribed) && (!l.special || specialUse(n.Role) != "")
	}
	// inside tells of mailboxes whether there is a subscribed one in them that is not listed
	// itself.
	inside := map[uint64]bool{}
	if l.recursive {
		byID := map[uint64]*node{}
		for _, n := range t {
			byID[n.ID] = n
		}
		for _, n := range t {
			if !selected(n) || fits(n) {
				continue
			}
			for parent := byID[n.Parent]; parent != nil && !inside[parent.ID]; parent = byID[parent.Parent] {
				inside[parent.ID] = true
			}
		}
	}
	word := "LIST"
	if l.old {
		word = "LSUB"
	}
	for _, n := range t {
		if !fits(n) || !selected(n) && !inside[n.ID] {
			continue
		}
		c.startList(word, n, l.tellSubscribed)
		if inside[n.ID] && !l.old {
			c.out = append(c.out, ` ("CHILDINFO" ("SUBSCRIBED"))`...)
		}
		c.out = append(c.out, "\r\n"...)
		if l.status != nil && selected(n) {
			if err := c.tellStatus(ctx, n, l.status); err != nil {
				return err
			}
		}
		if err := c.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// startList writes the answer to LIST or LSUB for a mailbox, without its end.
func (c *conn) startList(word string, n *node, tellSubscribed bool) {
	attributes := []string{`\HasNoChildren`}
	if n.children > 0 {
		attributes[0] = `\HasChildren`
	}
	if word == "LSUB" && !n.IsSubscribed {
		attributes = append(attributes, `\Noselect`)
	}
	if tellSubscribed && n.IsSubscribed {
		attributes = append(attributes, `\Subscribed`)
	}
	if use := specialUse(n.Role); use != "" {
		attributes = append(attributes, use)
	}
	c.out = fmt.Appendf(c.out, "* %s (%s) \"/\" ", word, strings.Join(attributes, " "))
	c.out = c.quoteName(c.out, n.path)
}

func (c *conn) namespace(_ context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	c.out = append(c.out, "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n"...)
	return "", nil
}

// statusItems are what STATUS can tell, in the order it was asked.
type statusItems struct{ names []string }

func (p *parser) statusItems() *statusItems {
	items := &statusItems{}
	p.list(func() {
		name := p.keyword()
		switch name {
		case "MESSAGES", "RECENT", "UIDNEXT", "UIDVALIDITY", "UNSEEN", "DELETED", "SIZE", "HIGHESTMODSEQ", "MAILBOXID", "APPENDLIMIT":
			items.names = append(items.names, name)
		default:
			p.fail("STATUS does not know " + printable(name))
		}
	})
	if len(items.names) == 0 {
		p.fail("The status of what?")
	}
	return items
}

func (c *conn) status(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	name := p.mailbox()
	p.space()
	items := p.statusItems()
	if err := p.end(); err != nil {
		return "", err
	}
	n, err := c.find(ctx, name)
	if err != nil {
		return "", err
	}
	return "", c.tellStatus(ctx, n, items)
}

func (c *conn) tellStatus(ctx context.Context, n *node, items *statusItems) error {
	values := make([]string, len(items.names))
	for i, name := range items.names {
		var value any
		switch name {
		case "MESSAGES":
			value = n.Total + n.Deleted
		case "RECENT":
			value = 0
		case "UIDNEXT":
			value = n.UIDNext
		case "UIDVALIDITY":
			value = n.UIDValidity
		case "UNSEEN":
			value = n.NotSeen
		case "DELETED":
			value = n.Deleted
		case "SIZE":
			value = n.Bytes
		case "HIGHESTMODSEQ":
			if err := c.tellModSeqs(ctx); err != nil {
				return err
			}
			modseq, err := c.Store.HighestModSeq(ctx, c.user.Account, n.ID)
			if errors.Is(err, store.ErrNotFound) {
				return nil // it was removed just now
			}
			if err != nil {
				return err
			}
			value = modseq
		case "MAILBOXID":
			value = fmt.Sprintf("(%s)", mailboxID(n.ID))
		case "APPENDLIMIT":
			value = c.MaxMessageBytes
		}
		values[i] = fmt.Sprint(name, " ", value)
	}
	c.out = append(c.out, "* STATUS "...)
	c.out = c.quoteName(c.out, n.path)
	c.out = fmt.Appendf(c.out, " (%s)\r\n", strings.Join(values, " "))
	return nil
}

// The IDs of OBJECTID are those of JMAP (RFC 8474 asks for that).
const mailboxPrefix, emailPrefix, threadPrefix = "f", "m", "t"

func mailboxID(id uint64) string { return fmt.Sprint(mailboxPrefix, id) }
func emailID(id uint64) string   { return fmt.Sprint(emailPrefix, id) }
func threadID(id uint64) string  { return fmt.Sprint(threadPrefix, id) }

// makePath makes a mailbox and those it is in, and gives the ID of the last one. path names
// one that does not exist.
func (c *conn) makePath(ctx context.Context, t tree, path, role string) (uint64, error) {
	path = canonical(path)
	parent, names := uint64(0), strings.Split(path, separator)
	for _, name := range names {
		if err := store.CheckMailboxName(name); err != nil {
			return 0, failure(err)
		}
	}
	for i := len(names) - 1; i > 0; i-- {
		if n := t.find(strings.Join(names[:i], separator)); n != nil {
			parent, names = n.ID, names[i:]
			break
		}
	}
	for i, name := range names {
		m := store.NewMailbox{Parent: parent, Name: name}
		if i == len(names)-1 {
			m.Role = role
		}
		id, err := c.Store.AddMailbox(ctx, c.user.Account, m)
		if err != nil {
			return 0, failure(err)
		}
		parent = id
	}
	return parent, nil
}

func (c *conn) create(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	path := p.mailbox()
	role := ""
	if p.take(' ') {
		p.list(func() {
			if !p.is("USE") {
				p.fail("CREATE knows only USE")
			}
			p.space()
			p.list(func() {
				p.need('\\')
				attribute := `\` + p.atom()
				if role != "" || roleOf(attribute) == "" {
					if p.err == nil {
						p.err = no("USEATTR", "A mailbox cannot be for "+attribute)
					}
					return
				}
				role = roleOf(attribute)
			})
		})
	}
	if err := p.end(); err != nil {
		return "", err
	}
	// With a separator at the end it is said to become a mailbox for others.
	path = strings.TrimSuffix(path, separator)
	t, err := c.tree(ctx)
	if err != nil {
		return "", err
	}
	if t.find(path) != nil {
		return "", no("ALREADYEXISTS", "There is a mailbox with this name already")
	}
	if role != "" && slices.ContainsFunc(t, func(n *node) bool { return n.Role == role }) {
		return "", no("USEATTR", "There is a mailbox for "+specialUse(role)+" already")
	}
	id, err := c.makePath(ctx, t, path, role)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("[MAILBOXID (%s)] Created", mailboxID(id)), nil
}

func (c *conn) remove(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	path := p.mailbox()
	if err := p.end(); err != nil {
		return "", err
	}
	n, err := c.find(ctx, path)
	if err != nil {
		return "", err
	}
	if n.Role == store.RoleInbox {
		return "", no("CANNOT", "INBOX always stays")
	}
	err = c.Store.DestroyMailbox(ctx, c.user.Account, n.ID, true)
	if errors.Is(err, store.ErrHasChildren) {
		return "", no("HASCHILDREN", "Remove the mailboxes in it first")
	}
	if err != nil {
		return "", failure(err)
	}
	if c.box != nil && c.box.id == n.ID {
		c.close()
	}
	return "", nil
}

func (c *conn) rename(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	from := p.mailbox()
	p.space()
	to := p.mailbox()
	if err := p.end(); err != nil {
		return "", err
	}
	to = canonical(strings.TrimSuffix(to, separator))
	t, err := c.tree(ctx)
	if err != nil {
		return "", err
	}
	n := t.find(from)
	switch {
	case n == nil:
		return "", errNoMailbox
	case t.find(to) != nil:
		return "", no("ALREADYEXISTS", "There is a mailbox with this name already")
	case strings.HasPrefix(to, n.path+separator) && n.Role != store.RoleInbox:
		return "", no("CANNOT", "A mailbox cannot be in itself")
	}
	if n.Role == store.RoleInbox {
		// INBOX stays, and all that is in it goes to the new one (RFC 9051, 6.3.6).
		id, err := c.makePath(ctx, t, to, "")
		if err != nil {
			return "", err
		}
		_, err = c.Store.CopyMessages(ctx, c.user.Account, n.ID, store.AllUIDs, id, true)
		return "", err
	}
	parent := uint64(0)
	name := to
	if i := strings.LastIndex(to, separator); i >= 0 {
		name = to[i+1:]
		if up := t.find(to[:i]); up != nil {
			parent = up.ID
		} else if parent, err = c.makePath(ctx, t, to[:i], ""); err != nil {
			return "", err
		}
	}
	return "", failure(c.Store.UpdateMailbox(ctx, c.user.Account, n.ID, store.MailboxUpdate{Name: &name, Parent: &parent}))
}

func (c *conn) subscribe(ctx context.Context, p *parser, _ string) (string, error) {
	return c.setSubscribed(ctx, p, true)
}

func (c *conn) unsubscribe(ctx context.Context, p *parser, _ string) (string, error) {
	return c.setSubscribed(ctx, p, false)
}

func (c *conn) setSubscribed(ctx context.Context, p *parser, subscribed bool) (string, error) {
	p.space()
	path := p.mailbox()
	if err := p.end(); err != nil {
		return "", err
	}
	n, err := c.find(ctx, path)
	if errors.Is(err, errNoMailbox) && !subscribed {
		// The subscription went with the mailbox. Thunderbird ends that of the old name after it
		// renamed one.
		return "", nil
	}
	if err != nil || n.IsSubscribed == subscribed {
		return "", err
	}
	return "", failure(c.Store.UpdateMailbox(ctx, c.user.Account, n.ID, store.MailboxUpdate{IsSubscribed: &subscribed}))
}

// The quota is one for the whole account, with an empty name.

func (c *conn) getQuota(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	root := p.astring()
	if err := p.end(); err != nil {
		return "", err
	}
	if root != "" {
		return "", no("NONEXISTENT", "There is no such quota")
	}
	return "", c.tellQuota(ctx)
}

func (c *conn) getQuotaRoot(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	path := p.mailbox()
	if err := p.end(); err != nil {
		return "", err
	}
	n, err := c.find(ctx, path)
	if err != nil {
		return "", err
	}
	c.out = append(c.out, "* QUOTAROOT "...)
	c.out = c.quoteName(c.out, n.path)
	c.out = append(c.out, " \"\"\r\n"...)
	return "", c.tellQuota(ctx)
}

func (c *conn) tellQuota(ctx context.Context) error {
	used, quota, _, err := c.Store.Usage(ctx, c.user.Account)
	if err != nil {
		return err
	}
	c.out = append(c.out, `* QUOTA "" (`...)
	if quota > 0 {
		kilobytes := func(n int64) int64 { return int64(math.Ceil(float64(n) / 1024)) }
		c.out = fmt.Appendf(c.out, "STORAGE %d %d", kilobytes(used), kilobytes(quota))
	}
	c.out = append(c.out, ")\r\n"...)
	return nil
}
