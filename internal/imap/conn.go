// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/netserver"
	"github.com/gsid-nl/misiv-server/internal/store"
	"github.com/gsid-nl/misiv-server/internal/uidset"
	"github.com/gsid-nl/misiv-server/internal/utf7"
)

const (
	// maxLine is the longest line of a command: some programs name thousands of UIDs. Before
	// the login nothing needs to be as long.
	maxLine, maxLoginLine = 60 << 10, 8 << 10
	// maxErrors is how many commands one connection may get wrong: more is a program that
	// speaks something else.
	maxErrors = 25
	// maxFailures is how many passwords it may get wrong.
	maxFailures = 5
	// flushAt is how much is written at once, about.
	flushAt = 64 << 10
)

// The ends of a connection that the client hears about.
var (
	errTimeout     = goodbye("UNAVAILABLE", "Nothing came in for too long")
	errStopping    = goodbye("UNAVAILABLE", "The server is stopping, try again later")
	errPanic       = goodbye("SERVERBUG", "Something went wrong on this server, try again later")
	errTooLong     = goodbye("", "The command is too long")
	errMistakes    = goodbye("", "Too many commands are wrong")
	errFailures    = goodbye("AUTHENTICATIONFAILED", "Too many failed logins")
	errInjected    = goodbye("", "Nothing may come after STARTTLS before the encryption")
	errLoggedOut   = goodbye("UNAVAILABLE", "The password or the account was changed, log in again")
	errMailboxGone = goodbye("", "The mailbox that is open was removed")
	errLogout      = goodbye("", "Until next time")
)

// farewell is why the server closes a connection.
type farewell struct{ code, text string }

func (f *farewell) Error() string {
	if f.code != "" {
		return "[" + f.code + "] " + f.text
	}
	return f.text
}

func goodbye(code, text string) error { return &farewell{code, text} }

// conn is one connection.
type conn struct {
	*server
	raw net.Conn
	// conn is raw, or the encryption and the compression on top of it.
	conn      net.Conn
	encrypted bool
	ip        netip.Addr
	// client is what the mail program said it is with ID, for the log, and idFields the same with the
	// names in lower case. clientDue: the program has logged in, and is counted (package clients)
	// when it said what it is, or did something else.
	client    []any
	idFields  map[string]string
	clientDue bool
	// tls is the encryption, or nil.
	tls *tls.ConnectionState

	in  netserver.Input
	out []byte
	// broken is why nothing more comes in or goes out.
	broken error
	errors int

	user     auth.User
	failures int
	// checked is when user was still right. unwatch stops the signals of changes.
	checked time.Time
	unwatch func()

	// What the client turned on. rev2 is IMAP4rev2, and utf8 that names and headers come as
	// they are instead of encoded.
	rev2, utf8, condstore, qresync bool

	// notifying is nil until the client says with NOTIFY what it wants to hear.
	notifying *notifying
	// box is the mailbox that is open, or nil.
	box *selected
	// found is the result of the last search that was kept, which $ stands for.
	found uidset.Set

	// waiting: for input, so the connection can stop. changed: something changed in the
	// account, and with idling that ends the waiting. elsewhere is the same, and is for the
	// mailboxes that are not open.
	mu                                            sync.Mutex
	waiting, stopping, changed, elsewhere, idling bool
}

// Serve runs the connection until it ends.
func (c *conn) Serve(ctx context.Context) {
	defer c.raw.Close()
	defer c.logOut()
	// What is being done when the server stops can finish.
	ctx = context.WithoutCancel(ctx)
	err := c.serve(ctx)
	var last *farewell
	if !errors.As(err, &last) {
		if err != nil && !brokeOff(err) {
			c.Log.Error("a connection failed", "ip", c.ip.String(), "account", c.user.Account, "error", err)
			last = errPanic.(*farewell)
		} else {
			return
		}
	}
	if err != errLogout {
		c.out = fmt.Appendf(c.out, "* BYE %s\r\n", last)
	}
	if c.flush() != nil {
		return
	}
	if err != errLogout {
		c.drain()
	}
	if c.encrypted {
		// Says that this is the end, and nobody cut it off.
		c.conn.Close()
	}
}

// serve does commands until the connection ends, and tells why.
func (c *conn) serve(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			c.Log.Error("handling a connection failed", "ip", c.ip.String(), "account", c.user.Account, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			// What is in out can stop halfway an answer, which goes on until a certain number of
			// bytes. So this can be lost, and the client only sees the end.
			c.out, err = nil, errPanic
		}
	}()
	if c.immediate {
		if err := c.encrypt(ctx); err != nil {
			return err
		}
	}
	c.out = fmt.Appendf(c.out, "* OK [CAPABILITY %s] %s Misiv is ready\r\n", c.capabilities(), c.Hostname)
	for {
		if err := c.listen(ctx); err != nil {
			return err
		}
		line, err := c.readLine()
		if err != nil {
			return err
		}
		if err := c.command(ctx, line); err != nil {
			return err
		}
		if c.errors >= maxErrors {
			return errMistakes
		}
	}
}

// drain reads what the other side still sends for a moment. Closing a connection with
// something unread can throw away the last answer before the other side has seen it.
func (c *conn) drain() {
	half, ok := c.conn.(interface{ CloseWrite() error })
	if !ok || half.CloseWrite() != nil {
		return
	}
	c.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.CopyN(io.Discard, c.raw, 1<<20)
}

// brokeOff tells whether an error is the end of the connection by the other side.
func brokeOff(err error) bool {
	var broken net.Error
	var record tls.RecordHeaderError
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &broken) || errors.As(err, &record) || errors.Is(err, errHandshake)
}

// errHandshake is an encryption that did not begin, which is logged already.
var errHandshake = errors.New("the encryption failed")

func (c *conn) encrypt(ctx context.Context) error {
	c.raw.SetDeadline(time.Now().Add(time.Minute))
	conn := tls.Server(c.raw, c.TLS)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.Log.Info("encrypting a connection failed", "ip", c.ip.String(), "error", err)
		return errHandshake
	}
	state := conn.ConnectionState()
	c.conn, c.encrypted, c.tls = conn, true, &state
	return nil
}

// readLine reads a line without its end.
func (c *conn) readLine() (string, error) {
	limit := maxLine
	if c.user.Account == 0 {
		limit = maxLoginLine
	}
	for seen := 0; ; {
		unread := c.in.Unread()
		if i := bytes.IndexByte(unread[seen:], '\n'); i >= 0 {
			line := string(bytes.TrimSuffix(unread[:seen+i], []byte("\r")))
			c.in.Skip(seen + i + 1)
			return line, nil
		}
		if seen = len(unread); seen > limit {
			c.broken = errTooLong
		}
		if err := c.more(); err != nil {
			return "", err
		}
	}
}

// readFull reads n bytes, which must not be many: the literals of a command.
func (c *conn) readFull(n int) (string, error) {
	var b strings.Builder
	b.Grow(n)
	_, err := io.Copy(&b, &body{c, int64(n)})
	return b.String(), err
}

// discard reads n bytes and forgets them.
func (c *conn) discard(n int64) error {
	if n > 4*c.MaxMessageBytes {
		return errTooLong
	}
	_, err := io.Copy(io.Discard, &body{c, n})
	return err
}

// body reads the bytes of a literal from the connection.
type body struct {
	c    *conn
	left int64
}

func (b *body) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	for len(b.c.in.Unread()) == 0 {
		if err := b.c.more(); err != nil {
			return 0, err
		}
	}
	n := copy(p, b.c.in.Unread()[:min(b.left, int64(len(b.c.in.Unread())))])
	b.c.in.Skip(n)
	b.left -= int64(n)
	return n, nil
}

// more waits for input. This is the moment the answers go out, so commands that came in
// together get their answers together.
func (c *conn) more() error {
	timeout := c.commandTimeout
	if c.user.Account == 0 {
		timeout = c.loginTimeout
	}
	input, err := c.wait(time.Now().Add(timeout), false)
	if err == nil && !input {
		c.broken = errTimeout
		return errTimeout
	}
	return err
}

// wait waits for input until a time, or with idling also until something changes in the
// account, which tellChanges tells of. input is false when nothing came in.
func (c *conn) wait(until time.Time, idling bool) (input bool, err error) {
	if c.broken == nil {
		c.broken = c.flush()
	}
	if c.broken != nil {
		return false, c.broken
	}
	c.in.Shrink()
	if cap(c.out) > 8<<10 {
		// Most connections wait most of the time, and then they should take little memory.
		c.out = nil
	}
	c.mu.Lock()
	switch {
	case c.stopping:
		c.mu.Unlock()
		c.broken = errStopping
		return false, c.broken
	case idling && (c.changed || c.elsewhere):
		c.mu.Unlock()
		return false, nil
	}
	c.waiting, c.idling = true, idling
	c.raw.SetReadDeadline(until)
	c.mu.Unlock()

	err = c.in.Fill(c.conn)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting = false
	switch {
	case err == nil:
		return true, nil
	case !errors.Is(err, os.ErrDeadlineExceeded):
	case !c.stopping:
		return false, nil
	default:
		err = errStopping
	}
	c.broken = err
	return false, err
}

// wake has a connection that waits in IDLE or after NOTIFY look at what changed. The hub calls it, also for
// the changes of this connection itself.
func (c *conn) wake() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changed, c.elsewhere = true, true
	if c.waiting && c.idling {
		c.raw.SetReadDeadline(time.Unix(1, 0))
	}
}

// Stop ends the connection as soon as it waits for a command.
func (c *conn) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopping = true
	if c.waiting {
		c.raw.SetReadDeadline(time.Unix(1, 0))
	}
}

func (c *conn) flush() error {
	if len(c.out) == 0 {
		return nil
	}
	err := c.write(c.out)
	c.out = c.out[:0]
	return err
}

func (c *conn) write(text []byte) error {
	c.raw.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.conn.Write(text)
	if err != nil {
		c.broken = err
	}
	return err
}

// flushIfFull writes when there is much to write.
func (c *conn) flushIfFull() error {
	if len(c.out) < flushAt {
		return nil
	}
	return c.flush()
}

func (c *conn) logOut() {
	if c.clientDue {
		c.countClient()
	}
	if c.unwatch != nil {
		c.unwatch()
		c.unwatch = nil
	}
}

// checkUser ends the connection of somebody who could not log in again now.
func (c *conn) checkUser(ctx context.Context) error {
	if c.user.Account == 0 || time.Since(c.checked) < c.checkEvery {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	still, err := c.Auth.Still(ctx, c.user)
	if err != nil {
		// The database is away, which is no reason to log everybody out.
		c.Log.Error("looking up an account again failed", "account", c.user.Account, "error", err)
		return nil
	}
	if !still {
		return errLoggedOut
	}
	c.checked = time.Now()
	return nil
}

// command does one command and answers it. An error ends the connection.
func (c *conn) command(ctx context.Context, line string) error {
	if err := c.checkUser(ctx); err != nil {
		return err
	}
	p := &parser{c: c, rest: line}
	tag := p.word("a tag", func(b byte) bool { return isAstring(b) && b != '+' })
	if p.err != nil || len(tag) > 100 {
		c.errors++
		if line != "" {
			c.out = append(c.out, "* BAD A command starts with a tag\r\n"...)
		}
		return p.skip()
	}
	p.space()
	name := p.keyword()
	uid := name == "UID"
	if uid {
		p.space()
		name += " " + p.keyword()
	}
	if c.clientDue && name != "ID" && name != "CAPABILITY" {
		// A program that says what it is does so right after the login.
		c.countClient()
	}
	var own store.Own
	if c.notifying != nil {
		ctx = own.Context(ctx)
	}
	done, err := c.run(ctx, p, tag, name)
	c.knowOwn(ctx, &own)
	if err == nil {
		// The client hears what changed before the answer, and can count on it after that.
		err = c.update(ctx, !keepsNumbers[name], false)
	}
	var refused *answer
	switch {
	case err == nil:
	case errors.As(err, &refused):
		if refused.bad {
			c.errors++
		}
		if err := p.skip(); err != nil {
			return err
		}
	default:
		var last *farewell
		if c.broken != nil || errors.As(err, &last) {
			return err
		}
		c.Log.Error("a command failed", "ip", c.ip.String(), "account", c.user.Account, "command", name, "error", err)
		refused = no("UNAVAILABLE", "Temporary problem on this server, try again later").(*answer)
	}
	if refused != nil {
		c.out = fmt.Appendf(c.out, "%s %s\r\n", tag, refused)
		return c.flushIfFull()
	}
	if done == "" {
		done = "Done"
	}
	c.out = fmt.Appendf(c.out, "%s OK %s\r\n", tag, done)
	switch name {
	case "LOGOUT":
		return errLogout
	case "STARTTLS":
		if err := c.flush(); err != nil {
			return err
		}
		return c.encrypt(ctx)
	case "COMPRESS":
		if err := c.flush(); err != nil {
			return err
		}
		c.beginCompression()
	}
	return c.flushIfFull()
}

// keepsNumbers are the commands that cannot have an EXPUNGE in their answer: the client can
// have sent the next command already, with sequence numbers from before it.
var keepsNumbers = map[string]bool{"FETCH": true, "STORE": true, "SEARCH": true, "SORT": true, "THREAD": true}

// The states a connection is in: every command is for some of them.
type phase int

const (
	anyTime phase = iota
	beforeLogin
	afterLogin
	withMailbox
)

// A command reads its arguments, does its work, and gives the text of its OK, or nothing.
type command struct {
	when phase
	run  func(c *conn, ctx context.Context, p *parser, tag string) (string, error)
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"CAPABILITY":   {anyTime, (*conn).capability},
		"NOOP":         {anyTime, (*conn).noop},
		"LOGOUT":       {anyTime, (*conn).logout},
		"ID":           {anyTime, (*conn).id},
		"STARTTLS":     {beforeLogin, (*conn).beginTLS},
		"LOGIN":        {beforeLogin, (*conn).login},
		"AUTHENTICATE": {beforeLogin, (*conn).authenticate},
		"ENABLE":       {afterLogin, (*conn).enable},
		"NOTIFY":       {afterLogin, (*conn).notify},
		"COMPRESS":     {afterLogin, (*conn).compress},
		"SELECT":       {afterLogin, (*conn).selectMailbox},
		"EXAMINE":      {afterLogin, (*conn).examine},
		"CREATE":       {afterLogin, (*conn).create},
		"DELETE":       {afterLogin, (*conn).remove},
		"RENAME":       {afterLogin, (*conn).rename},
		"SUBSCRIBE":    {afterLogin, (*conn).subscribe},
		"UNSUBSCRIBE":  {afterLogin, (*conn).unsubscribe},
		"LIST":         {afterLogin, (*conn).list},
		"LSUB":         {afterLogin, (*conn).listSubscribed},
		"NAMESPACE":    {afterLogin, (*conn).namespace},
		"STATUS":       {afterLogin, (*conn).status},
		"APPEND":       {afterLogin, (*conn).append},
		"IDLE":         {afterLogin, (*conn).idle},
		"GETQUOTA":     {afterLogin, (*conn).getQuota},
		"GETQUOTAROOT": {afterLogin, (*conn).getQuotaRoot},
		"CHECK":        {withMailbox, (*conn).noop},
		"CLOSE":        {withMailbox, (*conn).closeMailbox},
		"UNSELECT":     {withMailbox, (*conn).unselect},
		"EXPUNGE":      {withMailbox, (*conn).expunge},
		"SEARCH":       {withMailbox, (*conn).search},
		"SORT":         {withMailbox, (*conn).sort},
		"THREAD":       {withMailbox, (*conn).thread},
		"FETCH":        {withMailbox, (*conn).fetch},
		"STORE":        {withMailbox, (*conn).store},
		"COPY":         {withMailbox, (*conn).copy},
		"MOVE":         {withMailbox, (*conn).move},
		"UID EXPUNGE":  {withMailbox, (*conn).expungeUIDs},
		"UID SEARCH":   {withMailbox, (*conn).searchUIDs},
		"UID SORT":     {withMailbox, (*conn).sortUIDs},
		"UID THREAD":   {withMailbox, (*conn).threadUIDs},
		"UID FETCH":    {withMailbox, (*conn).fetchUIDs},
		"UID STORE":    {withMailbox, (*conn).storeUIDs},
		"UID COPY":     {withMailbox, (*conn).copyUIDs},
		"UID MOVE":     {withMailbox, (*conn).moveUIDs},
	}
}

func (c *conn) run(ctx context.Context, p *parser, tag, name string) (string, error) {
	if p.err != nil {
		return "", p.err
	}
	cmd, known := commands[name]
	switch {
	case !known:
		return "", bad("Unknown command " + printable(name))
	case cmd.when == beforeLogin && c.user.Account != 0:
		return "", bad("You are logged in already")
	case cmd.when >= afterLogin && c.user.Account == 0:
		return "", bad("Log in first")
	case cmd.when == withMailbox && c.box == nil:
		return "", bad("Open a mailbox first")
	}
	return cmd.run(c, ctx, p, tag)
}

// quote writes text as a string: in quotes, or as a literal when it has something that cannot
// be in quotes.
func (c *conn) quote(out []byte, s string) []byte {
	plain := true
	for i := range len(s) {
		if b := s[i]; b < ' ' || b == 0x7f || b > 0x7f && !c.utf8 {
			plain = false
			break
		}
	}
	if !plain || len(s) > 1000 || c.utf8 && !utf8.ValidString(s) {
		// Nothing may have a NUL.
		s = strings.ReplaceAll(s, "\x00", "")
		return append(fmt.Appendf(out, "{%d}\r\n", len(s)), s...)
	}
	out = append(out, '"')
	for i := range len(s) {
		if s[i] == '"' || s[i] == '\\' {
			out = append(out, '\\')
		}
		out = append(out, s[i])
	}
	return append(out, '"')
}

// nquote is quote, with NIL for nothing.
func (c *conn) nquote(out []byte, s string) []byte {
	if s == "" {
		return append(out, "NIL"...)
	}
	return c.quote(out, s)
}

// quoteName writes the name of a mailbox.
func (c *conn) quoteName(out []byte, path string) []byte {
	if !c.utf8 {
		path = utf7.Encode(path)
	}
	return c.quote(out, path)
}

// failure turns an error of the store into an answer, when it is the fault of the command.
func failure(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errNoMailbox
	case errors.Is(err, store.ErrExists):
		return no("ALREADYEXISTS", "There is a mailbox with this name already")
	case errors.Is(err, store.ErrOverQuota):
		return no("OVERQUOTA", "The account is full")
	case errors.Is(err, store.ErrTooManyKeywords):
		return no("LIMIT", "The message has too many keywords")
	case errors.Is(err, store.ErrInvalid):
		return no("CANNOT", "This is not possible")
	}
	return err
}
