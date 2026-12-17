// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package sievefilter runs the Sieve scripts of the accounts that a message comes in for, and
// puts what they decide in its route: where it goes in each account (store.Placement), what
// the worker sends (Action), and what the scripts remember. The caller makes the messages that
// go on (Result.Redirects), and the copies of a message that scripts changed (Result.Copies).
package sievefilter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// maxCached is how many compiled scripts a Filter keeps.
const maxCached = 1000

// Filter runs scripts. It is safe for use by many connections at once.
type Filter struct {
	Store    *store.Store
	Hostname string
	Log      *slog.Logger

	mu     sync.Mutex
	cached map[blob.ID]*sieve.Script
}

// Message is a message that came in, as it is stored: with Return-Path on top.
type Message struct {
	Content   io.ReaderAt
	Size      int64
	Header    message.Header
	BodyStart int64
	// Sender is that of the envelope, empty for a bounce.
	Sender   string
	Received time.Time
	// Junk are the accounts whose filter takes it for spam, with how sure it is, and Judged
	// tells that a filter looked at it.
	Junk   map[uint64]float64
	Judged bool
	// Forged: somebody else can have sent it in the name of Sender, who then gets no refusal and
	// no answer while away.
	Forged bool
}

// Result is what the caller has to do itself.
type Result struct {
	// Redirects are messages to send on as they came, for outbox.Forward.
	Redirects []store.Forward
	// Copies are the messages that scripts changed, an account after another.
	Copies []Copy
	// Rejected: the scripts of all accounts refuse the message, with this reason. Other
	// servers can be told so at once, and then nothing else happens.
	Rejected string
}

// Copy is a message that the script of an account changed, with the Return-Path of this
// server on top. Keep: the account gets it in place of the message as it came, so it needs a
// route of its own (Split). Redirects send it on.
type Copy struct {
	Account   uint64
	Keep      bool
	Message   *sieve.Changed
	Redirects []store.Forward
}

// Size is how many bytes the copy of a message is.
func (c Copy) Size(m Message) int64 { return c.Message.Size(m.Size - m.BodyStart) }

// WriteTo writes the copy of a message.
func (c Copy) WriteTo(w io.Writer, m Message) error {
	return c.Message.WriteTo(w, io.NewSectionReader(m.Content, m.BodyStart, m.Size-m.BodyStart))
}

// Action is something for the worker to send about a message.
type Action struct {
	// To is the address the message came to, and Sender that of its envelope.
	To       string
	Sender   string
	Reject   *sieve.Reject   `json:",omitempty"`
	Vacation *sieve.Vacation `json:",omitempty"`
	Notify   *sieve.Notify   `json:",omitempty"`
}

// Run runs the scripts of the accounts in route.Sieve, and puts what they decide in route.
func (f *Filter) Run(ctx context.Context, route *store.Route, m Message) (Result, error) {
	var result Result
	rejected := 0
	for _, to := range route.Sieve {
		if !slices.Contains(route.Accounts, to.Account) {
			continue
		}
		done, err := f.runOne(ctx, route, &result, to, m)
		if err != nil {
			return Result{}, fmt.Errorf("account %d: %w", to.Account, err)
		}
		if done != nil && done.Reject != nil {
			rejected++
			result.Rejected = done.Reject.Reason
		}
	}
	redirected := len(result.Redirects) > 0 || slices.ContainsFunc(result.Copies, func(c Copy) bool { return len(c.Redirects) > 0 })
	if rejected == 0 || rejected < len(route.Accounts) || len(route.Forwards) > 0 || redirected {
		result.Rejected = ""
	}
	return result, nil
}

// runOne runs the script of one account. It gives nil when the account has none, or its script
// failed.
func (f *Filter) runOne(ctx context.Context, route *store.Route, result *Result, to store.SieveRecipient, m Message) (*sieve.Result, error) {
	active, err := f.Store.ActiveSieveScript(ctx, to.Account)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil // it was deactivated just now
	}
	if err != nil {
		return nil, err
	}
	script, err := f.compile(active)
	if err != nil {
		f.Log.Warn("a Sieve script cannot run", "account", to.Account, "script", active.Name, "error", err)
		return nil, nil
	}
	e := &environment{ctx: ctx, f: f, account: to.Account}
	in := sieve.Input{
		Message:  sieve.Message{Header: m.Header, Bytes: m.Content, BodyStart: m.BodyStart, Size: m.Size},
		Envelope: sieve.Envelope{From: m.Sender, To: to.To.String()},
		Now:      m.Received, Zone: time.Local, Env: e,
	}
	if score, junk := m.Junk[to.Account]; junk {
		in.Spam = &score
	} else if m.Judged {
		in.Spam = new(float64)
	}
	res := script.Run(in)
	if e.err != nil {
		return nil, e.err
	}
	if res.Error != nil {
		f.Log.Warn("a Sieve script failed, the message goes to the inbox", "account", to.Account, "script", active.Name, "error", res.Error)
		return nil, nil
	}

	place := store.Placement{Keep: res.Keep}
	flags := slices.Clone(res.KeepFlags)
	for _, into := range res.FileInto {
		id, err := e.mailboxFor(into)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(place.Mailboxes, id) {
			place.Mailboxes = append(place.Mailboxes, id)
		}
		flags = append(flags, into.Flags...)
	}
	place.Flags, place.Keywords = flagsOf(flags)
	place.Discard = !place.Keep && len(place.Mailboxes) == 0
	if !place.Keep || len(place.Mailboxes) > 0 || place.Flags != 0 || len(place.Keywords) > 0 {
		if route.Places == nil {
			route.Places = map[uint64]store.Placement{}
		}
		route.Places[to.Account] = place
	}

	var redirects []store.Forward
	if len(res.Redirects) > 0 {
		forward := store.Forward{Address: to.To, Account: to.Account}
		for _, r := range res.Redirects {
			a, err := address.ParseRemote(r.Address)
			if err != nil {
				f.Log.Info("a Sieve script redirects to an address that is not good", "account", to.Account, "address", r.Address)
				continue
			}
			forward.To = append(forward.To, a)
		}
		if len(forward.To) > 0 {
			redirects = []store.Forward{forward}
		}
	}
	// The account keeps the message as its script made it, and sends on that one, or the one
	// before enclose.
	if res.Message != nil {
		own := Copy{Account: to.Account, Keep: true, Message: withReturnPath(m.Header, res.Message)}
		if res.Redirect == res.Message {
			own.Redirects = redirects
		}
		result.Copies = append(result.Copies, own)
	}
	switch {
	case len(redirects) == 0 || res.Redirect == res.Message && res.Message != nil:
	case res.Redirect == nil:
		result.Redirects = append(result.Redirects, redirects...)
	default:
		result.Copies = append(result.Copies, Copy{Account: to.Account, Message: withReturnPath(m.Header, res.Redirect), Redirects: redirects})
	}
	add := func(a Action) error {
		a.To, a.Sender = to.To.String(), m.Sender
		b, err := json.Marshal(a)
		route.Actions = append(route.Actions, store.SieveAction{Account: to.Account, Action: b})
		return err
	}
	// Spam gets no answer: its sender is seldom who it says.
	_, junk := m.Junk[to.Account]
	if res.Reject != nil && !junk && !m.Forged {
		if err := add(Action{Reject: res.Reject}); err != nil {
			return nil, err
		}
	}
	if res.Vacation != nil && !junk && !m.Forged {
		if err := add(Action{Vacation: res.Vacation}); err != nil {
			return nil, err
		}
	}
	for _, n := range res.Notify {
		if err := add(Action{Notify: &n}); err != nil {
			return nil, err
		}
	}
	for _, d := range res.Duplicates {
		route.Seen = append(route.Seen, store.SieveSeen{Account: to.Account, Hash: duplicateKey(d.Key), Until: m.Received.Add(d.Period), Refresh: d.Refresh})
	}
	return res, nil
}

// withReturnPath keeps the Return-Path of this server on top of a message a script changed:
// addheader puts new fields above it, and enclose makes a header without it.
func withReturnPath(before message.Header, changed *sieve.Changed) *sieve.Changed {
	c := *changed
	if len(before) == 0 || !strings.EqualFold(before[0].Name, "Return-Path") {
		return &c
	}
	i := slices.IndexFunc(c.Header, func(f message.Field) bool { return string(f.Raw) == string(before[0].Raw) })
	switch {
	case i == 0:
		return &c
	case i < 0:
		c.Header = append(message.Header{before[0]}, c.Header...)
	default:
		moved := append(message.Header{c.Header[i]}, c.Header[:i]...)
		c.Header = append(moved, c.Header[i+1:]...)
	}
	return &c
}

func duplicateKey(key string) blob.ID { return sha256.Sum256([]byte("duplicate\x00" + key)) }

// VacationKey is what the worker remembers about an answer to a sender while away.
func VacationKey(handle, sender string) blob.ID {
	return sha256.Sum256([]byte("vacation\x00" + handle + "\x00" + strings.ToLower(sender)))
}

// compile gives a script ready to run, from the cache when it was compiled before.
func (f *Filter) compile(sc store.SieveScript) (*sieve.Script, error) {
	f.mu.Lock()
	script := f.cached[sc.Hash]
	f.mu.Unlock()
	if script != nil {
		return script, nil
	}
	script, err := sieve.Compile(string(sc.Content), nil)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	if f.cached == nil || len(f.cached) >= maxCached {
		f.cached = map[blob.ID]*sieve.Script{}
	}
	f.cached[sc.Hash] = script
	f.mu.Unlock()
	return script, nil
}

// flagsOf splits IMAP flags in those every client knows and keywords. \Deleted and \Recent
// are not for a message that comes in.
func flagsOf(list []string) (flags store.Flags, keywords []string) {
	known := map[string]store.Flags{`\seen`: store.Seen, `\answered`: store.Answered, `\flagged`: store.Flagged, `\draft`: store.Draft}
	for _, flag := range list {
		lower := strings.ToLower(flag)
		if bit, ok := known[lower]; ok {
			flags |= bit
		} else if !strings.HasPrefix(flag, `\`) && store.CheckKeywords([]string{flag}) == nil && !slices.Contains(keywords, lower) {
			keywords = append(keywords, lower)
		}
	}
	return flags, keywords
}

// environment is what a script asks about the account.
type environment struct {
	ctx       context.Context
	f         *Filter
	account   uint64
	mailboxes []store.Mailbox
	loaded    bool
	// err is the first thing that failed: then the message is tried again later.
	err error
}

func (e *environment) fail(err error) {
	if e.err == nil {
		e.err = err
	}
}

func (e *environment) load() []store.Mailbox {
	if !e.loaded && e.err == nil {
		list, err := e.f.Store.Mailboxes(e.ctx, e.account)
		e.fail(err)
		e.mailboxes, e.loaded = list, err == nil
	}
	return e.mailboxes
}

// path gives the name of a mailbox as IMAP has it: with its parents, separated by a slash,
// and INBOX for the inbox.
func path(list []store.Mailbox, m store.Mailbox) string {
	if m.Role == store.RoleInbox {
		return "INBOX"
	}
	name := m.Name
	for depth := 0; m.Parent != 0 && depth < store.MaxMailboxDepth; depth++ {
		i := slices.IndexFunc(list, func(p store.Mailbox) bool { return p.ID == m.Parent })
		if i < 0 {
			break
		}
		m = list[i]
		parent := m.Name
		if m.Role == store.RoleInbox {
			parent = "INBOX"
		}
		name = parent + "/" + name
	}
	return name
}

func (e *environment) byName(name string) (store.Mailbox, bool) {
	list := e.load()
	if strings.EqualFold(name, "INBOX") {
		name = "INBOX"
	}
	for _, m := range list {
		if path(list, m) == name {
			return m, true
		}
	}
	return store.Mailbox{}, false
}

// roles are the special uses of RFC 6154 that are roles of mailboxes.
var roles = map[string]string{
	`\junk`: store.RoleJunk, `\sent`: store.RoleSent, `\drafts`: store.RoleDrafts, `\trash`: store.RoleTrash, `\archive`: store.RoleArchive,
}

func (e *environment) byRole(use string) (store.Mailbox, bool) {
	role, ok := roles[strings.ToLower(use)]
	if !ok {
		return store.Mailbox{}, false
	}
	for _, m := range e.load() {
		if m.Role == role {
			return m, true
		}
	}
	return store.Mailbox{}, false
}

func (e *environment) byID(id string) (store.Mailbox, bool) {
	number, err := strconv.ParseUint(strings.TrimPrefix(id, "f"), 10, 64)
	if err != nil || !strings.HasPrefix(id, "f") {
		return store.Mailbox{}, false
	}
	for _, m := range e.load() {
		if m.ID == number {
			return m, true
		}
	}
	return store.Mailbox{}, false
}

// mailboxFor gives the mailbox of fileinto: the one with the ID, the special use or the name,
// or a new one with :create. Without one it is the inbox.
func (e *environment) mailboxFor(into sieve.FileInto) (uint64, error) {
	if m, ok := e.byID(into.MailboxID); into.MailboxID != "" && ok {
		return m.ID, e.err
	}
	if m, ok := e.byRole(into.SpecialUse); into.SpecialUse != "" && ok {
		return m.ID, e.err
	}
	if m, ok := e.byName(into.Mailbox); ok {
		return m.ID, e.err
	}
	if e.err != nil {
		return 0, e.err
	}
	if into.Create && into.Mailbox != "" && !strings.EqualFold(into.Mailbox, "INBOX") {
		if id, err := e.create(into.Mailbox, into.SpecialUse); err == nil {
			return id, nil
		} else if !errors.Is(err, store.ErrInvalid) && !errors.Is(err, store.ErrExists) {
			return 0, err
		}
	}
	m, ok := e.byName("INBOX")
	if !ok {
		return 0, fmt.Errorf("no inbox: %w", store.ErrNotFound)
	}
	return m.ID, e.err
}

// create makes a mailbox, with the parents that are not there yet.
func (e *environment) create(name, use string) (uint64, error) {
	parts := strings.Split(name, "/")
	var parent uint64
	var made []string
	for i := range parts[:len(parts)-1] {
		if m, ok := e.byName(strings.Join(parts[:i+1], "/")); ok {
			parent = m.ID
		} else {
			made = parts[i : len(parts)-1]
			break
		}
	}
	role := ""
	if r, ok := roles[strings.ToLower(use)]; ok {
		if _, taken := e.byRole(use); !taken {
			role = r
		}
	}
	id, err := e.f.Store.AddMailbox(e.ctx, e.account, store.NewMailbox{Parent: parent, Path: made, Name: parts[len(parts)-1], Role: role})
	e.loaded = false
	return id, err
}

func (e *environment) MailboxExists(name string) bool {
	_, ok := e.byName(name)
	return ok
}

func (e *environment) SpecialUseExists(mailbox string, uses []string) bool {
	for _, use := range uses {
		m, ok := e.byRole(use)
		if !ok {
			return false
		}
		if mailbox != "" {
			named, ok := e.byName(mailbox)
			if !ok || named.ID != m.ID {
				return false
			}
		}
	}
	return true
}

func (e *environment) MailboxIDExists(id string) bool {
	_, ok := e.byID(id)
	return ok
}

func (e *environment) Duplicate(key string, period time.Duration) bool {
	seen, err := e.f.Store.SieveSeenBefore(e.ctx, e.account, duplicateKey(key))
	e.fail(err)
	return seen
}

func (e *environment) Include(name string, global bool) (*sieve.Script, error) {
	if global {
		return nil, sieve.ErrNoScript
	}
	sc, err := e.f.Store.SieveScriptNamed(e.ctx, e.account, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, sieve.ErrNoScript
	}
	if err != nil {
		e.fail(err)
		return nil, err
	}
	return e.f.compile(sc)
}

func (e *environment) Value(name string) (string, bool) {
	switch name {
	case "domain":
		_, domain, ok := strings.Cut(e.f.Hostname, ".")
		return domain, ok
	case "host":
		return e.f.Hostname, e.f.Hostname != ""
	case "location":
		return "MDA", true
	case "name":
		return "Misiv server", true
	case "phase":
		return "during", true
	case "version":
		return "1.0", true
	}
	return "", false
}

// Split takes an account out of a route, with what the scripts decided for it: the route of a
// copy of its own.
func Split(route *store.Route, account uint64) store.Route {
	own := store.Route{Accounts: []uint64{account}, Trusted: route.Trusted, Author: route.Author}
	take := func(list []uint64) []uint64 {
		return slices.DeleteFunc(slices.Clone(list), func(a uint64) bool { return a == account })
	}
	if slices.Contains(route.Taught, account) {
		own.Taught = []uint64{account}
	}
	if slices.Contains(route.Away, account) {
		own.Away = []uint64{account}
	}
	route.Accounts, route.Taught, route.Away = take(route.Accounts), take(route.Taught), take(route.Away)
	if i := slices.IndexFunc(route.Sieve, func(s store.SieveRecipient) bool { return s.Account == account }); i >= 0 {
		own.Sieve = []store.SieveRecipient{route.Sieve[i]}
		route.Sieve = slices.Delete(slices.Clone(route.Sieve), i, i+1)
	}
	if p, ok := route.Places[account]; ok {
		own.Places = map[uint64]store.Placement{account: p}
		delete(route.Places, account)
	}
	var actions []store.SieveAction
	for _, a := range route.Actions {
		if a.Account == account {
			own.Actions = append(own.Actions, a)
		} else {
			actions = append(actions, a)
		}
	}
	var seen []store.SieveSeen
	for _, s := range route.Seen {
		if s.Account == account {
			own.Seen = append(own.Seen, s)
		} else {
			seen = append(seen, s)
		}
	}
	route.Actions, route.Seen = actions, seen
	return own
}

// Mailbox gives the mailbox that a fileinto or an :fcc names in an account, as a script files in
// it.
func (f *Filter) Mailbox(ctx context.Context, account uint64, into sieve.FileInto) (uint64, error) {
	e := &environment{ctx: ctx, f: f, account: account}
	return e.mailboxFor(into)
}
