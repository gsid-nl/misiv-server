// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	separator = "/"
	inbox     = "INBOX"
)

// canonical gives a name the form it has in a tree: INBOX in capitals, and as NFC.
func canonical(path string) string {
	path = norm.NFC.String(path)
	first, rest, nested := strings.Cut(path, separator)
	if strings.EqualFold(first, inbox) {
		first = inbox
	}
	if nested {
		return first + separator + rest
	}
	return first
}

// node is a mailbox with its whole name.
type node struct {
	store.Mailbox
	path     string
	children int
}

// tree is the mailboxes of an account, with INBOX first and the others by name.
type tree []*node

func newTree(mailboxes []store.Mailbox) tree {
	byID := map[uint64]*node{}
	var t tree
	for _, m := range mailboxes {
		n := &node{Mailbox: m}
		byID[m.ID] = n
		t = append(t, n)
	}
	var path func(n *node, depth int) string
	path = func(n *node, depth int) string {
		if n.path != "" {
			return n.path
		}
		switch parent := byID[n.Parent]; {
		case n.Role == store.RoleInbox:
			// Whatever it is called in JMAP, and wherever it is.
			n.path = inbox
		case parent == nil || depth > store.MaxMailboxDepth:
			n.path = n.Name
		default:
			n.path = path(parent, depth+1) + separator + n.Name
		}
		return n.path
	}
	for _, n := range t {
		path(n, 0)
		if parent := byID[n.Parent]; parent != nil && n.Role != store.RoleInbox {
			parent.children++
		}
	}
	slices.SortFunc(t, func(a, b *node) int {
		if first, second := a.Role == store.RoleInbox, b.Role == store.RoleInbox; first != second {
			if first {
				return -1
			}
			return 1
		}
		return strings.Compare(a.path, b.path)
	})
	return t
}

// find gives the mailbox with a name, or nil.
func (t tree) find(path string) *node {
	path = canonical(path)
	for _, n := range t {
		if n.path == path {
			return n
		}
	}
	return nil
}

// matches tells whether a name fits a pattern of LIST, in which * is anything and % is
// anything within one level.
func matches(pattern, name string) bool {
	pattern = canonical(pattern)
	if len(pattern)-strings.Count(pattern, "*")-strings.Count(pattern, "%") > len(name) {
		return false
	}
	// reach[i] tells whether the pattern so far fits the first i bytes of the name.
	reach := make([]bool, len(name)+1)
	reach[0] = true
	for p := range len(pattern) {
		switch c := pattern[p]; {
		case p > 0 && c == pattern[p-1] && (c == '*' || c == '%'):
		case c == '*' || c == '%':
			for i := range len(name) {
				reach[i+1] = reach[i+1] || reach[i] && (c == '*' || name[i] != separator[0])
			}
		default:
			for i := len(name); i > 0; i-- {
				reach[i] = reach[i-1] && name[i-1] == c
			}
			reach[0] = false
		}
	}
	return reach[len(name)]
}

// specialUse gives the attribute of a role (RFC 6154), or nothing.
func specialUse(role string) string {
	switch role {
	case store.RoleDrafts:
		return `\Drafts`
	case store.RoleSent:
		return `\Sent`
	case store.RoleArchive:
		return `\Archive`
	case store.RoleJunk:
		return `\Junk`
	case store.RoleTrash:
		return `\Trash`
	}
	return ""
}

// roleOf gives the role with an attribute, or nothing.
func roleOf(attribute string) string {
	for _, role := range []string{store.RoleDrafts, store.RoleSent, store.RoleArchive, store.RoleJunk, store.RoleTrash} {
		if strings.EqualFold(attribute, specialUse(role)) {
			return role
		}
	}
	return ""
}
