// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package managesieve lets mail programs change the Sieve scripts of an account (RFC 5804).
package managesieve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/clients"
	"github.com/gsid-nl/misiv-server/internal/netserver"
	"github.com/gsid-nl/misiv-server/internal/sieve"
	"github.com/gsid-nl/misiv-server/internal/stats"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	loginTimeout   = 2 * time.Minute
	commandTimeout = 30 * time.Minute
	writeTimeout   = 2 * time.Minute
	stopTimeout    = 15 * time.Second
	// maxLine is how long a line can be, without its literals.
	maxLine = 8 << 10
	// maxFailures is how many wrong logins a connection can have.
	maxFailures = 3
)

// Options are what the role needs.
type Options struct {
	// TLS is nil for a server that takes passwords without encryption.
	TLS   *tls.Config
	Auth  *auth.Authenticator
	Store *store.Store
	Log   *slog.Logger
	// MaxConnections and MaxConnectionsPerIP bound the connections at one time.
	MaxConnections, MaxConnectionsPerIP int
}

// Serve lets programs change scripts until the context is done. Connections are encrypted
// after STARTTLS.
func Serve(ctx context.Context, listener net.Listener, o Options) error {
	n := &netserver.Server{
		Log: o.Log, MaxConnections: o.MaxConnections, MaxConnectionsPerIP: o.MaxConnectionsPerIP, StopTimeout: stopTimeout,
		Open: func(raw net.Conn, ip netip.Addr) netserver.Conn {
			stats.Count(stats.ManageSieveConnections)
			return &conn{Options: &o, raw: raw, conn: raw, ip: ip, stop: make(chan struct{})}
		},
		Refuse: "BYE (TRYLATER) \"Too many connections, try again later\"\r\n",
	}
	return n.Serve(ctx, listener)
}

type conn struct {
	*Options
	raw, conn net.Conn
	ip        netip.Addr
	in        *bufio.Reader
	out       *bufio.Writer
	encrypted bool
	// tls is the encryption, or nil.
	tls      *tls.ConnectionState
	user     auth.User
	failures int
	stop     chan struct{}
}

// reply is the end of the answer to a command: OK, NO or BYE, with a code and a text.
type reply struct {
	kind, code, text string
}

func (r *reply) Error() string { return r.kind + " " + r.text }

func no(code, format string, args ...any) error {
	return &reply{kind: "NO", code: code, text: fmt.Sprintf(format, args...)}
}

var (
	errLogout   = &reply{kind: "OK", text: "Goodbye"}
	errFailures = &reply{kind: "BYE", text: "Too many wrong logins"}
	errTooLong  = &reply{kind: "BYE", text: "The line is too long"}
	errIdle     = &reply{kind: "BYE", text: "Nothing happened for too long"}
	errStopping = &reply{kind: "BYE", code: "TRYLATER", text: "The server stops"}
	// errSyntax is a command that cannot be read.
	errSyntax = no("", "This command is not right")
)

// Serve runs the connection until it ends.
func (c *conn) Serve(ctx context.Context) {
	defer c.raw.Close()
	ctx = context.WithoutCancel(ctx)
	c.in, c.out = bufio.NewReaderSize(c.conn, 16<<10), bufio.NewWriter(c.conn)
	err := c.serve(ctx)
	var last *reply
	if errors.As(err, &last) {
		c.write(last)
		c.flush()
	} else if err != nil && !brokeOff(err) {
		c.Log.Error("a connection failed", "ip", c.ip.String(), "account", c.user.Account, "error", err)
	}
	if c.encrypted {
		c.conn.Close()
	}
}

// Stop asks the connection to end after the command it is doing.
func (c *conn) Stop() {
	select {
	case <-c.stop:
	default:
		close(c.stop)
		// A connection that waits for a command stops waiting.
		c.raw.SetReadDeadline(time.Now())
	}
}

func (c *conn) stopping() bool {
	select {
	case <-c.stop:
		return true
	default:
		return false
	}
}

func brokeOff(err error) bool {
	var broken *net.OpError
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &broken)
}

func (c *conn) serve(ctx context.Context) error {
	c.capabilities()
	if err := c.flush(); err != nil {
		return err
	}
	for {
		timeout := loginTimeout
		if c.user.Account != 0 {
			timeout = commandTimeout
		}
		c.raw.SetReadDeadline(time.Now().Add(timeout))
		// A Stop before this deadline set its deadline of now, which is gone.
		if c.stopping() {
			return errStopping
		}
		args, err := c.readCommand()
		if c.stopping() {
			return errStopping
		}
		var timedOut net.Error
		if errors.As(err, &timedOut) && timedOut.Timeout() {
			return errIdle
		}
		if err == nil {
			err = c.command(ctx, args)
		}
		var r *reply
		if errors.As(err, &r) && r.kind != "BYE" && err != errLogout {
			c.write(r)
			err = nil
		}
		if err != nil {
			return err
		}
		if err := c.flush(); err != nil {
			return err
		}
	}
}

// word is a part of a command: an atom, or a string (quoted or a literal).
type word struct {
	text   string
	string bool
}

// readCommand reads the words of a command, with its literals.
func (c *conn) readCommand() ([]word, error) {
	var words []word
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		literal := -1
		for line != "" {
			switch {
			case line[0] == ' ':
				line = line[1:]
			case line[0] == '"':
				text, rest, ok := unquote(line)
				if !ok {
					return nil, errSyntax
				}
				words, line = append(words, word{text: text, string: true}), rest
			case line[0] == '{':
				end := strings.IndexByte(line, '}')
				if end < 0 || end != len(line)-1 {
					return nil, errSyntax
				}
				n, err := strconv.Atoi(strings.TrimSuffix(line[1:end], "+"))
				if err != nil || n < 0 {
					return nil, errSyntax
				}
				literal, line = n, ""
			default:
				end := strings.IndexAny(line, " \"{")
				if end < 0 {
					end = len(line)
				}
				words, line = append(words, word{text: line[:end]}), line[end:]
			}
		}
		if literal < 0 {
			return words, nil
		}
		if literal > sieve.MaxSize {
			if _, err := io.CopyN(io.Discard, c.in, int64(literal)); err != nil {
				return nil, err
			}
			if _, err := c.readLine(); err != nil {
				return nil, err
			}
			return nil, no("QUOTA/MAXSIZE", "A script has at most %d bytes", sieve.MaxSize)
		}
		b := make([]byte, literal)
		if _, err := io.ReadFull(c.in, b); err != nil {
			return nil, err
		}
		words = append(words, word{text: string(b), string: true})
	}
}

func (c *conn) readLine() (string, error) {
	var b []byte
	for {
		part, more, err := c.in.ReadLine()
		if err != nil {
			return "", err
		}
		if b = append(b, part...); len(b) > maxLine {
			return "", errTooLong
		}
		if !more {
			return string(b), nil
		}
	}
}

// unquote reads a quoted string at the start of s.
func unquote(s string) (text, rest string, ok bool) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return b.String(), s[i+1:], true
		case '\\':
			if i++; i == len(s) || s[i] != '"' && s[i] != '\\' {
				return "", "", false
			}
		}
		b.WriteByte(s[i])
	}
	return "", "", false
}

func quote(s string) string {
	if strings.ContainsAny(s, "\r\n") || len(s) > 1024 {
		return fmt.Sprintf("{%d}\r\n%s", len(s), s)
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (c *conn) write(r *reply) {
	c.out.WriteString(r.kind)
	if r.code != "" {
		c.out.WriteString(" (" + r.code + ")")
	}
	if r.text != "" {
		c.out.WriteString(" " + quote(r.text))
	}
	c.out.WriteString("\r\n")
}

func (c *conn) flush() error {
	c.raw.SetWriteDeadline(time.Now().Add(writeTimeout))
	return c.out.Flush()
}

func (c *conn) mayLogIn() bool { return c.TLS == nil || c.encrypted }

func (c *conn) capabilities() {
	line := func(name, value string) {
		c.out.WriteString(quote(name))
		if value != "" || name == "SASL" {
			c.out.WriteString(" " + quote(value))
		}
		c.out.WriteString("\r\n")
	}
	line("IMPLEMENTATION", "Misiv server")
	line("SIEVE", strings.Join(sieve.Extensions, " "))
	if c.user.Account == 0 {
		if c.mayLogIn() {
			line("SASL", "PLAIN")
		} else {
			line("SASL", "")
		}
		if c.TLS != nil && !c.encrypted {
			line("STARTTLS", "")
		}
	} else {
		line("OWNER", c.user.Address.String())
	}
	line("MAXREDIRECTS", strconv.Itoa(sieve.MaxRedirects))
	line("NOTIFY", "mailto")
	line("VERSION", "1.0")
	c.out.WriteString("OK\r\n")
}

// command does a command, and gives its last line as a reply. OK is nil.
func (c *conn) command(ctx context.Context, args []word) error {
	if len(args) == 0 || args[0].string {
		return errSyntax
	}
	name := strings.ToUpper(args[0].text)
	args = args[1:]
	strs := func(n int) ([]string, error) {
		if len(args) != n {
			return nil, no("", "%s takes %d arguments", name, n)
		}
		out := make([]string, n)
		for i, a := range args {
			if !a.string {
				return nil, no("", "%s takes strings", name)
			}
			out[i] = a.text
		}
		return out, nil
	}
	switch name {
	case "CAPABILITY":
		c.capabilities()
		return nil
	case "LOGOUT":
		return errLogout
	case "NOOP":
		if len(args) == 1 && args[0].string {
			return &reply{kind: "OK", code: "TAG " + quote(args[0].text), text: "Done"}
		}
		return &reply{kind: "OK", text: "Done"}
	case "STARTTLS":
		return c.startTLS(ctx)
	case "AUTHENTICATE":
		return c.authenticate(ctx, args)
	}
	if c.user.Account == 0 {
		return no("", "Log in first")
	}
	switch name {
	case "LISTSCRIPTS":
		if len(args) != 0 {
			return errSyntax
		}
		list, err := c.Store.SieveScripts(ctx, c.user.Account)
		if err != nil {
			return err
		}
		for _, sc := range list {
			c.out.WriteString(quote(sc.Name))
			if sc.Active {
				c.out.WriteString(" ACTIVE")
			}
			c.out.WriteString("\r\n")
		}
		return &reply{kind: "OK", text: "Listed"}
	case "GETSCRIPT":
		a, err := strs(1)
		if err != nil {
			return err
		}
		sc, err := c.Store.SieveScriptNamed(ctx, c.user.Account, a[0])
		if errors.Is(err, store.ErrNotFound) {
			return no("NONEXISTENT", "There is no script with that name")
		} else if err != nil {
			return err
		}
		fmt.Fprintf(c.out, "{%d}\r\n%s\r\n", len(sc.Content), sc.Content)
		return &reply{kind: "OK", text: "Here it is"}
	case "PUTSCRIPT":
		a, err := strs(2)
		if err != nil {
			return err
		}
		return c.putScript(ctx, a[0], []byte(a[1]))
	case "CHECKSCRIPT":
		a, err := strs(1)
		if err != nil {
			return err
		}
		if err := check([]byte(a[0])); err != nil {
			return err
		}
		return &reply{kind: "OK", text: "The script is good"}
	case "HAVESPACE":
		if len(args) != 2 || !args[0].string || args[1].string {
			return errSyntax
		}
		size, err := strconv.ParseUint(args[1].text, 10, 32)
		if err != nil {
			return errSyntax
		}
		if size > sieve.MaxSize {
			return no("QUOTA/MAXSIZE", "A script has at most %d bytes", sieve.MaxSize)
		}
		list, err := c.Store.SieveScripts(ctx, c.user.Account)
		if err != nil {
			return err
		}
		exists := false
		for _, sc := range list {
			exists = exists || sc.Name == args[0].text
		}
		if !exists && len(list) >= store.MaxSieveScripts {
			return no("QUOTA/MAXSCRIPTS", "An account has at most %d scripts", store.MaxSieveScripts)
		}
		return &reply{kind: "OK", text: "There is room"}
	case "SETACTIVE":
		a, err := strs(1)
		if err != nil {
			return err
		}
		var id uint64
		if a[0] != "" {
			sc, err := c.Store.SieveScriptNamed(ctx, c.user.Account, a[0])
			if errors.Is(err, store.ErrNotFound) {
				return no("NONEXISTENT", "There is no script with that name")
			} else if err != nil {
				return err
			}
			id = sc.ID
		}
		if err := c.Store.ActivateSieveScript(ctx, c.user.Account, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return &reply{kind: "OK", text: "Done"}
	case "DELETESCRIPT":
		a, err := strs(1)
		if err != nil {
			return err
		}
		sc, err := c.Store.SieveScriptNamed(ctx, c.user.Account, a[0])
		if err == nil {
			err = c.Store.DestroySieveScript(ctx, c.user.Account, sc.ID)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			return no("NONEXISTENT", "There is no script with that name")
		case errors.Is(err, store.ErrActive):
			return no("ACTIVE", "The script is active")
		case err != nil:
			return err
		}
		return &reply{kind: "OK", text: "Deleted"}
	case "RENAMESCRIPT":
		a, err := strs(2)
		if err != nil {
			return err
		}
		if err := checkName(a[1]); err != nil {
			return err
		}
		sc, err := c.Store.SieveScriptNamed(ctx, c.user.Account, a[0])
		if err == nil && a[0] != a[1] {
			err = c.Store.UpdateSieveScript(ctx, c.user.Account, sc.ID, a[1], nil)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			return no("NONEXISTENT", "There is no script with that name")
		case errors.Is(err, store.ErrExists):
			return no("ALREADYEXISTS", "A script has that name already")
		case err != nil:
			return err
		}
		return &reply{kind: "OK", text: "Renamed"}
	}
	return no("", "There is no command %s", name)
}

func checkName(name string) error {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > store.MaxSieveName ||
		strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 }) {
		return no("", "A name has 1 to %d characters, without control characters", store.MaxSieveName)
	}
	return nil
}

// check gives an error for a script that cannot run.
func check(content []byte) error {
	if !utf8.Valid(content) {
		return no("", "A script is text in UTF-8")
	}
	if _, err := sieve.Compile(string(content), nil); err != nil {
		return no("", "%v", err)
	}
	return nil
}

func (c *conn) putScript(ctx context.Context, name string, content []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := check(content); err != nil {
		return err
	}
	sc, err := c.Store.SieveScriptNamed(ctx, c.user.Account, name)
	switch {
	case err == nil:
		err = c.Store.UpdateSieveScript(ctx, c.user.Account, sc.ID, "", content)
	case errors.Is(err, store.ErrNotFound):
		_, err = c.Store.AddSieveScript(ctx, c.user.Account, name, content)
	}
	switch {
	case errors.Is(err, store.ErrTooManyScripts):
		return no("QUOTA/MAXSCRIPTS", "An account has at most %d scripts", store.MaxSieveScripts)
	case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrNotFound):
		return no("TRYLATER", "The script changed at the same time, try again")
	case err != nil:
		return err
	}
	return &reply{kind: "OK", text: "Stored"}
}

func (c *conn) startTLS(ctx context.Context) error {
	if c.TLS == nil || c.encrypted {
		return no("", "The connection cannot be encrypted (again)")
	}
	if c.in.Buffered() > 0 {
		return &reply{kind: "BYE", text: "Commands came before the encryption"}
	}
	c.write(&reply{kind: "OK", text: "Begin"})
	if err := c.flush(); err != nil {
		return err
	}
	c.raw.SetDeadline(time.Now().Add(time.Minute))
	conn := tls.Server(c.raw, c.TLS)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.Log.Info("encrypting a connection failed", "ip", c.ip.String(), "error", err)
		return io.EOF
	}
	c.raw.SetDeadline(time.Time{})
	state := conn.ConnectionState()
	c.conn, c.encrypted, c.tls = conn, true, &state
	c.in, c.out = bufio.NewReaderSize(conn, 16<<10), bufio.NewWriter(conn)
	c.capabilities()
	return nil
}

func (c *conn) authenticate(ctx context.Context, args []word) error {
	if c.user.Account != 0 {
		return no("", "Logged in already")
	}
	if len(args) == 0 || len(args) > 2 || !args[0].string {
		return errSyntax
	}
	if !strings.EqualFold(args[0].text, "PLAIN") {
		return no("", "This server knows PLAIN")
	}
	if !c.mayLogIn() {
		return no("ENCRYPT-NEEDED", "Encrypt the connection first, with STARTTLS")
	}
	var response string
	if len(args) == 2 {
		if !args[1].string {
			return errSyntax
		}
		response = args[1].text
	} else {
		c.out.WriteString("\"\"\r\n")
		if err := c.flush(); err != nil {
			return err
		}
		more, err := c.readCommand()
		if err != nil {
			return err
		}
		if len(more) != 1 || !more[0].string {
			return errSyntax
		}
		if response = more[0].text; response == "*" {
			return no("", "The login is cancelled")
		}
	}
	text, err := base64.StdEncoding.DecodeString(response)
	parts := bytes.Split(text, []byte{0})
	if err != nil || len(parts) != 3 {
		return no("", "This is not a login in base64")
	}
	if len(parts[0]) > 0 && !bytes.Equal(parts[0], parts[1]) {
		return no("", "Logging in as somebody else is not possible")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	user, err := c.Auth.Login(ctx, "managesieve", c.ip, string(parts[1]), string(parts[2]))
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrWrong):
		if c.failures++; c.failures >= maxFailures {
			return errFailures
		}
		return no("", "Wrong address or password")
	case errors.Is(err, auth.ErrTooMany):
		return no("TRYLATER", "Too many failed logins from your network, try again later")
	default:
		return fmt.Errorf("checking a password: %w", err)
	}
	if !user.MayRead() {
		return no("", "This account cannot get at its mail now")
	}
	c.user = user
	stats.Count(stats.Logins+".managesieve", user.Address.Domain)
	// ManageSieve has no way for a program to say what it is.
	clients.Seen(user.Account, clients.Connection(clients.ManageSieve, c.ip, false, c.tls))
	c.Log.Info("logged in", "address", user.Address.String(), "ip", c.ip.String(), "tls", c.encrypted)
	return &reply{kind: "OK", text: "Welcome"}
}
