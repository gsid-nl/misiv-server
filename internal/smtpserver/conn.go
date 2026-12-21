// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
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
	"unicode"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/netserver"
)

const (
	// maxCommand is the longest command. RFC 4954 asks for 12288 bytes for a login.
	maxCommand = 16 << 10
	// maxErrors is how many commands one connection may get wrong: more is a program that
	// speaks something else.
	maxErrors = 10
)

// The answers to commands that are wrong.
var (
	errTooLong      = Reply(500, 5, 5, 2, "The command is too long")
	errCharacters   = Reply(500, 5, 5, 2, "A command has only printable characters, in UTF-8")
	errUnknown      = Reply(500, 5, 5, 1, "Unknown command")
	errSyntax       = Reply(501, 5, 5, 4, "The command is not complete, or has something after it")
	errHello        = Reply(503, 5, 5, 1, "Say EHLO first")
	errNoMail       = Reply(503, 5, 5, 1, "Say MAIL first")
	errInMail       = Reply(503, 5, 5, 1, "Not in the middle of a message")
	errNoRcpt       = Reply(554, 5, 5, 1, "The message has no recipients")
	errManyRcpt     = Reply(452, 4, 5, 3, "Too many recipients for one message")
	errTLS          = Reply(503, 5, 5, 1, "The connection is encrypted already")
	errNoTLS        = Reply(502, 5, 5, 1, "This server has no encryption")
	errInjected     = Reply(501, 5, 5, 1, "Nothing may come after STARTTLS before the encryption")
	errEncrypt      = Reply(523, 5, 7, 10, "Encrypt the connection first, with STARTTLS")
	errLoggedIn     = Reply(503, 5, 5, 1, "You are logged in already")
	errMechanism    = Reply(504, 5, 5, 4, "This server knows PLAIN and LOGIN")
	errNoLogin      = Reply(501, 5, 7, 0, "The login is cancelled")
	errResponse     = Reply(501, 5, 5, 2, "This is not a login in base64")
	errAs           = Reply(535, 5, 7, 8, "Logging in as somebody else is not possible")
	errManyMistakes = Reply(421, 4, 7, 0, "Too many errors, closing the connection")
	errTimeout      = Reply(421, 4, 4, 2, "Nothing came in for too long, closing the connection")
	errStopping     = Reply(421, 4, 3, 2, "The server is stopping, try again later")
	errPanic        = Reply(421, 4, 3, 0, "Temporary problem on this server, try again later")
)

// Conn is one connection.
type Conn struct {
	server *server
	raw    net.Conn
	// conn is raw, or the encryption on top of it.
	conn    net.Conn
	tls     *tls.ConnectionState
	ip      netip.Addr
	session Session
	// auth is the session, when people can log in.
	auth Authenticator

	in  netserver.Input
	out []byte

	helo     string
	loggedIn bool
	errors   int
	hangUp   bool
	// again is a command that ended a message halfway, and is still to be done.
	again *string

	// The message that is coming in.
	mail       bool
	utf8       bool
	recipients int
	// until is when the content must be complete, and zero outside the content.
	until time.Time

	// waiting: for a command, so the connection can stop.
	mu                sync.Mutex
	waiting, stopping bool

	// broken is why nothing more comes in.
	broken error
}

// IP is the address of the other side.
func (c *Conn) IP() netip.Addr { return c.ip }

// Helo is the name the other side gave itself, which can be any text.
func (c *Conn) Helo() string { return c.helo }

// TLS is the encryption, or nil.
func (c *Conn) TLS() *tls.ConnectionState { return c.tls }

// Implicit tells whether the connection was encrypted from the start (port 465), instead of after
// STARTTLS.
func (c *Conn) Implicit() bool { return c.server.Immediate }

// HangUp closes the connection after the answer to this command.
func (c *Conn) HangUp() { c.hangUp = true }

// Serve runs the connection until it ends.
func (c *Conn) Serve(ctx context.Context) {
	defer c.raw.Close()
	defer func() {
		if p := recover(); p != nil {
			c.server.Log.Error("handling a connection failed", "ip", c.ip.String(), "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			c.out = nil
			c.refuse(errPanic)
			c.flush()
		}
	}()
	if c.server.Immediate {
		if err := c.encrypt(ctx); err != nil {
			return
		}
	}
	c.session = c.server.session(c)
	c.auth, _ = c.session.(Authenticator)
	c.out = fmt.Appendf(c.out, "220 %s ESMTP Misiv\r\n", c.server.Hostname)
	err := c.converse(ctx)
	c.session.Reset()
	if e, ok := c.session.(Ender); ok {
		e.End()
	}
	var last *Answer
	if errors.As(err, &last) {
		c.refuse(last)
	} else if err != errQuit && err != errHungUp {
		return
	}
	if c.flush() != nil {
		return
	}
	if err != errQuit {
		c.drain()
	}
	if c.tls != nil {
		// Says that this is the end, and nobody cut it off.
		c.conn.Close()
	}
}

// drain reads what the other side still sends for a moment. Closing a connection with
// something unread can throw away the last answer before the other side has seen it.
func (c *Conn) drain() {
	half, ok := c.conn.(interface{ CloseWrite() error })
	if !ok || half.CloseWrite() != nil {
		return
	}
	c.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.CopyN(io.Discard, c.raw, 1<<20)
}

// The ends of a conversation that are no failure: after QUIT, and after HangUp.
var errQuit, errHungUp = errors.New("quit"), errors.New("hung up")

// converse does commands until the connection ends, and tells why. An Answer is still to
// be given.
func (c *Conn) converse(ctx context.Context) error {
	for {
		line, err := c.next()
		if err != nil {
			return err
		}
		err = c.command(ctx, line)
		var answer *Answer
		switch {
		case err == nil:
		case !errors.As(err, &answer) || answer.Code == 421:
			return err
		default:
			c.refuse(answer)
			switch answer.Code {
			case 500, 501, 502, 504, 555:
				// Not 503: one refused MAIL makes that the answer to all that was sent with it.
				c.errors++
			}
		}
		if c.hangUp {
			return errHungUp
		}
		if c.errors >= maxErrors {
			return errManyMistakes
		}
	}
}

// next gives the next command.
func (c *Conn) next() (string, error) {
	if c.again != nil {
		line := *c.again
		c.again = nil
		return line, nil
	}
	return c.readLine()
}

// readLine reads a line without its end, which can be a bare LF: no message depends on it.
func (c *Conn) readLine() (string, error) {
	for seen := 0; ; {
		unread := c.in.Unread()
		if i := bytes.IndexByte(unread[seen:], '\n'); i >= 0 {
			line := string(bytes.TrimSuffix(unread[:seen+i], []byte("\r")))
			c.in.Skip(seen + i + 1)
			return line, nil
		}
		if seen = len(unread); seen > maxCommand {
			c.broken = errTooLong
		}
		if err := c.more(); err != nil {
			return "", err
		}
	}
}

// more waits for input. This is the moment the answers go out, so commands that came in
// together get their answers together.
func (c *Conn) more() error {
	if c.broken == nil {
		c.broken = c.flush()
	}
	if c.broken == nil {
		c.broken = c.receiveMore()
	}
	return c.broken
}

func (c *Conn) receiveMore() error {
	until := time.Now().Add(c.server.commandTimeout)
	if !c.until.IsZero() {
		if c.until.Before(until) {
			until = c.until
		}
		c.raw.SetReadDeadline(until)
		return c.fill()
	}
	c.in.Shrink()
	if !c.wait(until) {
		return errStopping
	}
	err := c.fill()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting = false
	if c.stopping && err != nil {
		return errStopping
	}
	return err
}

func (c *Conn) fill() error {
	err := c.in.Fill(c.conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return errTimeout
	}
	return err
}

// wait begins waiting for a command, unless the server is stopping.
func (c *Conn) wait(until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopping {
		return false
	}
	c.waiting = true
	c.raw.SetReadDeadline(until)
	return true
}

// Stop ends the connection as soon as it waits for a command.
func (c *Conn) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopping = true
	if c.waiting {
		c.raw.SetReadDeadline(time.Unix(1, 0))
	}
}

func (c *Conn) flush() error {
	if len(c.out) == 0 {
		return nil
	}
	c.raw.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.conn.Write(c.out)
	c.out = c.out[:0]
	return err
}

// reply adds an answer with an enhanced code, which goes out when the server waits for more.
func (c *Conn) reply(code int, enhanced, text string) {
	c.out = fmt.Appendf(c.out, "%d %s %s\r\n", code, enhanced, text)
}

func (c *Conn) refuse(a *Answer) { c.reply(a.Code, a.Enhanced, a.Text) }

// command does one command. It answers itself when that worked; an Answer it returns is
// still to be given, and any other error ends the connection.
func (c *Conn) command(ctx context.Context, line string) error {
	if !utf8.ValidString(line) || strings.ContainsFunc(line, unicode.IsControl) {
		return errCharacters
	}
	verb, rest, _ := strings.Cut(strings.TrimRight(line, " "), " ")
	verb = strings.ToUpper(verb)
	alone := func(do func() error) error {
		if rest != "" {
			return errSyntax
		}
		return do()
	}
	switch verb {
	case "EHLO", "HELO":
		return c.hello(verb, rest)
	case "MAIL":
		return c.from(rest)
	case "RCPT":
		return c.to(rest)
	case "DATA":
		return alone(c.data)
	case "BDAT":
		return c.chunk(rest)
	case "RSET":
		return alone(func() error { c.reset(); c.reply(250, "2.0.0", "OK"); return nil })
	case "NOOP":
		c.reply(250, "2.0.0", "OK")
		return nil
	case "QUIT":
		return alone(func() error { c.reply(221, "2.0.0", "Goodbye"); return errQuit })
	case "STARTTLS":
		return alone(func() error { return c.startTLS(ctx) })
	case "AUTH":
		return c.login(rest)
	case "VRFY":
		// Who exists is only told about the recipients of a message.
		c.reply(252, "2.5.0", "Send a message to find out")
		return nil
	case "GET", "POST", "PUT", "HEAD", "OPTIONS", "CONNECT":
		// A web browser that somebody tricks into sending mail.
		c.hangUp = true
	}
	return errUnknown
}

func (c *Conn) reset() {
	c.mail, c.utf8, c.recipients = false, false, 0
	c.session.Reset()
}

func (c *Conn) hello(verb, name string) error {
	if name, _, _ = strings.Cut(name, " "); name == "" || len(name) > 255 {
		return errSyntax
	}
	c.reset()
	c.helo = name
	if verb == "HELO" {
		c.out = fmt.Appendf(c.out, "250 %s\r\n", c.server.Hostname)
		return nil
	}
	c.out = fmt.Appendf(c.out, "250-%s\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n", c.server.Hostname)
	if c.server.TLS != nil && c.tls == nil {
		c.out = append(c.out, "250-STARTTLS\r\n"...)
	}
	if c.auth != nil {
		if c.server.TLS == nil || c.tls != nil {
			c.out = append(c.out, "250-AUTH PLAIN LOGIN\r\n"...)
		}
		c.out = append(c.out, "250-DSN\r\n"...)
	}
	c.out = fmt.Appendf(c.out, "250-LIMITS RCPTMAX=%d\r\n250 SIZE %d\r\n", c.server.MaxRecipients, c.server.MaxMessageBytes)
	return nil
}

func (c *Conn) startTLS(ctx context.Context) error {
	switch {
	case c.tls != nil:
		return errTLS
	case c.server.TLS == nil:
		return errNoTLS
	case c.mail:
		return errInMail
	case len(c.in.Unread()) > 0:
		// Somebody between the two sides can put commands here, that would then seem to come
		// from the encrypted connection.
		c.hangUp = true
		return errInjected
	}
	c.reply(220, "2.0.0", "Go ahead")
	if err := c.flush(); err != nil {
		return err
	}
	if err := c.encrypt(ctx); err != nil {
		return err
	}
	// What was said before was not protected.
	c.reset()
	c.helo = ""
	return nil
}

func (c *Conn) encrypt(ctx context.Context) error {
	c.raw.SetDeadline(time.Now().Add(writeTimeout))
	conn := tls.Server(c.raw, c.server.TLS)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.server.Log.Info("encrypting a connection failed", "ip", c.ip.String(), "error", err)
		return err
	}
	state := conn.ConnectionState()
	c.conn, c.tls = conn, &state
	return nil
}

func (c *Conn) login(rest string) error {
	switch {
	case c.auth == nil:
		return errUnknown
	case c.helo == "":
		return errHello
	case c.server.TLS != nil && c.tls == nil:
		return errEncrypt
	case c.loggedIn:
		return errLoggedIn
	case c.mail:
		return errInMail
	}
	mechanism, response, _ := strings.Cut(rest, " ")
	var username, password string
	switch strings.ToUpper(mechanism) {
	case "PLAIN":
		text, err := c.response(response, "")
		if err != nil {
			return err
		}
		parts := strings.Split(text, "\x00")
		if len(parts) != 3 {
			return errResponse
		}
		if parts[0] != "" && parts[0] != parts[1] {
			return errAs
		}
		username, password = parts[1], parts[2]
	case "LOGIN":
		// Not a standard, but some versions of Outlook know nothing else.
		var err error
		if username, err = c.response(response, "Username:"); err != nil {
			return err
		}
		if password, err = c.response("", "Password:"); err != nil {
			return err
		}
	default:
		return errMechanism
	}
	if err := c.auth.Login(username, password); err != nil {
		return c.failed("AUTH", err)
	}
	c.loggedIn = true
	c.reply(235, "2.0.0", "Welcome")
	return nil
}

// response gives one part of a login: what came with the command, or the answer to a
// question.
func (c *Conn) response(given, question string) (string, error) {
	if given == "" {
		c.out = fmt.Appendf(c.out, "334 %s\r\n", base64.StdEncoding.EncodeToString([]byte(question)))
		var err error
		if given, err = c.readLine(); err != nil {
			return "", err
		}
		if given == "*" {
			return "", errNoLogin
		}
	} else if given == "=" {
		given = ""
	}
	text, err := base64.StdEncoding.DecodeString(given)
	if err != nil {
		return "", errResponse
	}
	return string(text), nil
}

func (c *Conn) from(rest string) error {
	switch {
	case c.helo == "":
		return errHello
	case c.mail:
		return errInMail
	}
	rest, ok := cutPrefix(rest, "FROM:")
	if !ok {
		return errSyntax
	}
	from, parameters, err := path(rest)
	if err != nil {
		return err
	}
	if from != "" && !strings.Contains(from, "@") {
		return errAddress
	}
	o, err := mailOptions(parameters, c.auth != nil)
	switch {
	case err != nil:
		return err
	case o.Size > c.server.MaxMessageBytes:
		return ErrTooLarge
	case !o.UTF8 && !ascii(from):
		return errNeedsUTF8
	}
	if err := c.session.Mail(from, o); err != nil {
		return c.failed("MAIL", err)
	}
	c.mail, c.utf8 = true, o.UTF8
	c.reply(250, "2.1.0", "OK")
	return nil
}

func (c *Conn) to(rest string) error {
	if !c.mail {
		return errNoMail
	}
	rest, ok := cutPrefix(rest, "TO:")
	if !ok {
		return errSyntax
	}
	to, parameters, err := path(rest)
	if err != nil {
		return err
	}
	if to == "" {
		return errAddress
	}
	if !strings.Contains(to, "@") {
		// Every server has a postmaster, also without a domain (RFC 5321, 4.5.1).
		to += "@" + c.server.Hostname
	}
	o, err := rcptOptions(parameters, c.auth != nil)
	switch {
	case err != nil:
		return err
	case !c.utf8 && !ascii(to):
		return errNeedsUTF8
	case c.recipients >= c.server.MaxRecipients:
		return errManyRcpt
	}
	if err := c.session.Rcpt(to, o); err != nil {
		return c.failed("RCPT", err)
	}
	c.recipients++
	c.reply(250, "2.1.5", "OK")
	return nil
}

// failed gives the answer for an error of the session, and logs it when it is not one.
func (c *Conn) failed(command string, err error) error {
	var answer *Answer
	if errors.As(err, &answer) {
		return answer
	}
	c.server.Log.Error("a command failed", "ip", c.ip.String(), "command", command, "error", err)
	return ErrTemporary
}
