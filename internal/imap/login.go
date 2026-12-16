// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package imap

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/auth"
)

// capabilities are what the client can use now.
func (c *conn) capabilities() string {
	// The ones for before the login. A client may send a literal without waiting.
	list := "IMAP4rev1 IMAP4rev2 LITERAL+ ID ENABLE IDLE"
	switch {
	case c.user.Account != 0:
		if !c.isCompressed() {
			list += " COMPRESS=DEFLATE"
		}
		return list + " NAMESPACE UNSELECT UIDPLUS MULTIAPPEND ESEARCH SEARCHRES LIST-EXTENDED LIST-STATUS MOVE BINARY CHILDREN SPECIAL-USE CREATE-SPECIAL-USE" +
			" SORT SORT=DISPLAY THREAD=ORDEREDSUBJECT THREAD=REFERENCES THREAD=REFS" +
			" STATUS=SIZE CONDSTORE QRESYNC OBJECTID PREVIEW WITHIN UTF8=ACCEPT QUOTA QUOTA=RES-STORAGE" + fmt.Sprintf(" APPENDLIMIT=%d", c.MaxMessageBytes)
	case c.mayLogIn():
		return list + " SASL-IR AUTH=PLAIN"
	default:
		return list + " STARTTLS LOGINDISABLED"
	}
}

// mayLogIn tells whether a password can be read here.
func (c *conn) mayLogIn() bool { return c.TLS == nil || c.encrypted }

func (c *conn) capability(_ context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	c.out = fmt.Appendf(c.out, "* CAPABILITY %s\r\n", c.capabilities())
	return "", nil
}

// noop does nothing, but tells what changed.
func (c *conn) noop(ctx context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	return "", c.update(ctx, true, true)
}

func (c *conn) logout(_ context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	c.box = nil
	c.out = fmt.Appendf(c.out, "* BYE %s\r\n", errLogout)
	return "", nil
}

// id tells what program this is, and logs what the other one is (RFC 2971).
func (c *conn) id(_ context.Context, p *parser, _ string) (string, error) {
	p.space()
	var client []any
	if !p.is("NIL") {
		p.list(func() {
			name := p.str()
			p.space()
			if value := p.nstring(); len(client) < 20 {
				client = append(client, printable(name), printable(value))
			}
		})
	}
	if err := p.end(); err != nil {
		return "", err
	}
	if len(client) > 0 {
		c.Log.Debug("a mail program", append([]any{"ip", c.ip.String(), "account", c.user.Account}, client...)...)
	}
	c.out = append(c.out, "* ID (\"name\" \"Misiv server\" \"vendor\" \"GSID\" \"support-url\" \"https://misiv.dev\")\r\n"...)
	return "", nil
}

// beginTLS says yes to STARTTLS. The encryption begins after that answer.
func (c *conn) beginTLS(_ context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	switch {
	case c.encrypted:
		return "", bad("The connection is encrypted already")
	case c.TLS == nil:
		return "", bad("This server has no encryption")
	case len(c.in.Unread()) > 0:
		// Somebody between the two sides can put commands here, that would then seem to come
		// from the encrypted connection.
		return "", errInjected
	}
	return "Go ahead", nil
}

func (c *conn) login(ctx context.Context, p *parser, _ string) (string, error) {
	if !c.mayLogIn() {
		return "", no("PRIVACYREQUIRED", "Encrypt the connection first, with STARTTLS")
	}
	p.space()
	username := p.astring()
	p.space()
	password := p.astring()
	if err := p.end(); err != nil {
		return "", err
	}
	return c.logIn(ctx, username, password)
}

func (c *conn) authenticate(ctx context.Context, p *parser, _ string) (string, error) {
	p.space()
	mechanism := p.keyword()
	response, given := "", p.take(' ')
	if given {
		response = p.word("a response", func(b byte) bool { return b > ' ' && b < 0x7f })
	}
	if err := p.end(); err != nil {
		return "", err
	}
	switch {
	case mechanism != "PLAIN":
		return "", no("", "This server knows PLAIN")
	case !c.mayLogIn():
		return "", no("PRIVACYREQUIRED", "Encrypt the connection first, with STARTTLS")
	case !given:
		c.out = append(c.out, "+ \r\n"...)
		var err error
		if response, err = c.readLine(); err != nil {
			return "", err
		}
		if response == "*" {
			return "", bad("The login is cancelled")
		}
	}
	text, err := base64.StdEncoding.DecodeString(response)
	parts := bytes.Split(text, []byte{0})
	if err != nil || len(parts) != 3 {
		return "", bad("This is not a login in base64")
	}
	if len(parts[0]) > 0 && !bytes.Equal(parts[0], parts[1]) {
		return "", no("AUTHORIZATIONFAILED", "Logging in as somebody else is not possible")
	}
	return c.logIn(ctx, string(parts[1]), string(parts[2]))
}

func (c *conn) logIn(ctx context.Context, username, password string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	user, err := c.Auth.Login(ctx, c.ip, username, password)
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrWrong):
		if c.failures++; c.failures >= maxFailures {
			return "", errFailures
		}
		return "", no("AUTHENTICATIONFAILED", "Wrong address or password")
	case errors.Is(err, auth.ErrTooMany):
		return "", no("UNAVAILABLE", "Too many failed logins from your network, try again later")
	default:
		return "", fmt.Errorf("checking a password: %w", err)
	}
	c.user, c.checked = user, time.Now()
	c.unwatch = c.Hub.Watch(user.Account, c.wake)
	return "[CAPABILITY " + c.capabilities() + "] Welcome", nil
}

// enable turns on what would confuse a client that does not know it.
func (c *conn) enable(ctx context.Context, p *parser, _ string) (string, error) {
	var names []string
	for p.take(' ') {
		names = append(names, p.keyword())
	}
	if len(names) == 0 {
		p.fail("Enable what?")
	}
	if err := p.end(); err != nil {
		return "", err
	}
	var enabled []string
	modSeqs := false
	for _, name := range names {
		switch name {
		case "IMAP4REV2":
			c.rev2, c.utf8 = true, true
			name = "IMAP4rev2"
		case "UTF8=ACCEPT":
			c.utf8 = true
		case "CONDSTORE":
			modSeqs = true
		case "QRESYNC":
			modSeqs, c.qresync = true, true
		default:
			continue
		}
		enabled = append(enabled, name)
	}
	c.out = append(c.out, strings.TrimRight("* ENABLED "+strings.Join(enabled, " "), " ")+"\r\n"...)
	if modSeqs {
		return "", c.tellModSeqs(ctx)
	}
	return "", nil
}

// idle waits, and tells what changes at once, until the client says DONE.
func (c *conn) idle(ctx context.Context, p *parser, _ string) (string, error) {
	if err := p.end(); err != nil {
		return "", err
	}
	c.out = append(c.out, "+ Waiting for changes\r\n"...)
	if err := c.update(ctx, true, true); err != nil {
		return "", err
	}
	looked := time.Now()
	for {
		if bytes.IndexByte(c.in.Unread(), '\n') >= 0 || len(c.in.Unread()) > 1000 {
			line, err := c.readLine()
			if err == nil && !strings.EqualFold(line, "DONE") {
				err = bad("IDLE ends with DONE")
			}
			return "", err
		}
		until, wake := time.Now().Add(c.checkEvery), true
		if c.hasChanged() {
			// A mailbox that gets a lot of mail is not looked at for every message.
			if until = looked.Add(c.pause); time.Now().After(until) {
				if err := c.update(ctx, true, false); err != nil {
					return "", err
				}
				looked = time.Now()
				continue
			}
			wake = false
		}
		if _, err := c.wait(until, wake); err != nil {
			return "", err
		}
		if err := c.checkUser(ctx); err != nil {
			return "", err
		}
	}
}

func (c *conn) hasChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changed
}
