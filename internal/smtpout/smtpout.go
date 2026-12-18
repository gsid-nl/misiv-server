// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package smtpout hands messages to the mail server of somebody else (RFC 5321). It sends
// the commands for a message at once when the server allows that, so a message takes two
// round trips, and a connection takes any number of messages.
package smtpout

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// The times RFC 5321 (4.5.3.2) says to wait at least, or longer.
const (
	commandTimeout = 5 * time.Minute
	// blockTimeout is for each piece of the content.
	blockTimeout = 3 * time.Minute
	// endTimeout is for the answer to the whole message: the server stores it, and checks it.
	endTimeout = 10 * time.Minute
)

// What an answer may have at most: more is a server that is broken, or means harm.
const (
	maxLine  = 4 << 10
	maxLines = 200
	maxText  = 1000
)

// Reply is an answer of a server.
type Reply struct {
	Code int
	// Enhanced is the code of RFC 3463 such as 5.1.1, or empty.
	Enhanced string
	// Text is the rest, on one line.
	Text string
}

// Positive tells whether the server did what it was asked.
func (r Reply) Positive() bool { return r.Code >= 200 && r.Code < 400 }

// Permanent tells whether trying again will not help.
func (r Reply) Permanent() bool { return r.Code >= 500 }

func (r Reply) String() string {
	s := strconv.Itoa(r.Code)
	for _, part := range []string{r.Enhanced, r.Text} {
		if part != "" {
			s += " " + part
		}
	}
	return s
}

// Error is for an answer that ends a conversation.
func (r Reply) Error() string { return r.String() }

// Message is what there is to send.
type Message struct {
	// Sender is empty for a message that must not be answered automatically.
	Sender string
	// Size is in bytes.
	Size int64
	// UTF8: the header or an address has characters outside ASCII. EightBit: the body does.
	UTF8, EightBit bool
	// HeaderOnly and EnvelopeID are for a bounce (RFC 3461).
	HeaderOnly bool
	EnvelopeID string
	// Open gives the content, with CRLF line ends.
	Open func() (io.ReadCloser, error)
}

// Recipient is somebody at the server.
type Recipient struct {
	Address string
	// Notify is NEVER, or a list of SUCCESS, FAILURE and DELAY; empty is what the server
	// does by itself.
	Notify string
	// Original is the address the sender used first, such as rfc822;ada@example.com.
	Original string
}

// Client is a connection to a server. It is not for use by more than one goroutine.
type Client struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	// hello is the name of this server.
	hello      string
	extensions map[string]string
	broken     bool
	// goodbye is an answer with 421: the server closes the connection, so it is the answer to
	// everything after it as well.
	goodbye Reply
	stop    func() bool
}

// New greets the server on a new connection. When ctx ends, so does everything that is
// going on. hello is the name of this server. It closes the connection after an error.
func New(ctx context.Context, conn net.Conn, hello string) (*Client, error) {
	c := &Client{hello: hello}
	c.use(ctx, conn)
	greeting, err := c.answer(commandTimeout)
	if err == nil && greeting.Code != 220 {
		err = greeting
	}
	if err == nil {
		err = c.greet()
	}
	if err != nil {
		c.abort()
		return nil, err
	}
	return c, nil
}

func (c *Client) use(ctx context.Context, conn net.Conn) {
	if c.stop != nil {
		c.stop()
	}
	c.conn, c.r, c.w = conn, bufio.NewReaderSize(conn, maxLine), bufio.NewWriterSize(conn, 32<<10)
	c.stop = context.AfterFunc(ctx, func() { conn.Close() })
}

func (c *Client) abort() {
	c.stop()
	c.conn.Close()
}

// Close ends the conversation. It does not wait for the answer.
func (c *Client) Close() {
	if !c.broken {
		c.conn.SetDeadline(time.Now().Add(5 * time.Second))
		c.w.WriteString("QUIT\r\n")
		c.w.Flush()
	}
	c.abort()
}

// Usable tells whether the server can take another message.
func (c *Client) Usable() bool { return !c.broken }

// Encrypted tells whether nobody in between can read what is sent.
func (c *Client) Encrypted() bool {
	_, ok := c.conn.(*tls.Conn)
	return ok
}

// Extension gives what the server says about an extension, such as SIZE.
func (c *Client) Extension(name string) (parameters string, ok bool) {
	parameters, ok = c.extensions[name]
	return parameters, ok
}

func (c *Client) greet() error {
	c.extensions = map[string]string{}
	reply, lines, err := c.command("EHLO " + c.hello)
	if err != nil {
		return err
	}
	if reply.Permanent() {
		// A very old server.
		if reply, _, err = c.command("HELO " + c.hello); err != nil {
			return err
		}
		lines = nil
	}
	if reply.Code != 250 {
		return reply
	}
	for _, line := range lines[min(1, len(lines)):] {
		name, parameters, _ := strings.Cut(line, " ")
		c.extensions[strings.ToUpper(name)] = strings.TrimSpace(parameters)
	}
	return nil
}

// ErrEarly is for a server, or somebody in between, that sends answers before they can be encrypted.
var ErrEarly = errors.New("the server sent something before the encryption")

// Addresses gives those of the two ends of the connection.
func (c *Client) Addresses() (local, remote net.Addr) { return c.conn.LocalAddr(), c.conn.RemoteAddr() }

// State gives what is known of the encryption.
func (c *Client) State() (state tls.ConnectionState, encrypted bool) {
	conn, ok := c.conn.(*tls.Conn)
	if !ok {
		return state, false
	}
	return conn.ConnectionState(), true
}

// StartTLS goes on with encryption. The connection is of no use after an error.
func (c *Client) StartTLS(ctx context.Context, config *tls.Config) error {
	reply, _, err := c.command("STARTTLS")
	if err != nil {
		return err
	}
	if reply.Code != 220 {
		return reply
	}
	if c.r.Buffered() > 0 {
		c.broken = true
		return ErrEarly
	}
	return c.encrypt(ctx, config)
}

func (c *Client) encrypt(ctx context.Context, config *tls.Config) error {
	conn := tls.Client(c.conn, config)
	handshake, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := conn.HandshakeContext(handshake); err != nil {
		c.broken = true
		return err
	}
	c.use(ctx, conn)
	return c.greet()
}

// Login is for a server that sends mail on for its customers.
func (c *Client) Login(user, password string) error {
	encode := base64.StdEncoding.EncodeToString
	methods, _ := c.Extension("AUTH")
	methods = " " + strings.ToUpper(methods) + " "
	commands := []string{"AUTH PLAIN " + encode([]byte("\x00"+user+"\x00"+password))}
	if !strings.Contains(methods, " PLAIN ") && strings.Contains(methods, " LOGIN ") {
		commands = []string{"AUTH LOGIN", encode([]byte(user)), encode([]byte(password))}
	}
	for i, command := range commands {
		reply, _, err := c.command(command)
		if err != nil {
			return err
		}
		if want := map[bool]int{true: 235, false: 334}[i == len(commands)-1]; reply.Code != want {
			return reply
		}
	}
	return nil
}

// ErrNotSent: the connection broke off before the end of the message, so it did not arrive.
var ErrNotSent = errors.New("the connection broke off")

// Send hands over a message. It gives an answer for each of the recipients, at most 100. An
// error means that there is none for those with an empty one. Unless it is an ErrNotSent, the
// message may have arrived.
func (c *Client) Send(m Message, recipients []Recipient) ([]Reply, error) {
	replies, sent, err := c.send(m, recipients)
	if err != nil && !sent {
		err = fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	return replies, err
}

func (c *Client) send(m Message, recipients []Recipient) (_ []Reply, sent bool, _ error) {
	replies := make([]Reply, len(recipients))
	all := func(reply Reply) ([]Reply, bool, error) {
		for i := range replies {
			if replies[i] == (Reply{}) || replies[i].Positive() {
				replies[i] = reply
			}
		}
		return replies, false, nil
	}
	if _, ok := c.Extension("SMTPUTF8"); m.UTF8 && !ok {
		return all(Reply{553, "5.6.7", "The server does not take characters outside ASCII in an address or a header"})
	}
	if _, ok := c.Extension("8BITMIME"); m.EightBit && !ok {
		var err error
		if m, err = sevenBit(m); err != nil {
			return replies, false, err
		}
	}
	if limit, _ := strconv.ParseInt(c.extensions["SIZE"], 10, 64); limit > 0 && m.Size > limit {
		return all(Reply{552, "5.3.4", fmt.Sprintf("The message has %d bytes, and the server takes at most %d", m.Size, limit)})
	}

	commands := []string{c.mail(m)}
	for _, r := range recipients {
		commands = append(commands, c.rcpt(r))
	}
	commands = append(commands, "DATA")
	_, pipelining := c.Extension("PIPELINING")
	if pipelining {
		for _, command := range commands {
			c.w.WriteString(command + "\r\n")
		}
		if err := c.flush(commandTimeout); err != nil {
			return replies, false, err
		}
	}
	// ask gives the answer to the next command.
	ask := func(i int) (Reply, error) {
		if pipelining {
			return c.answer(commandTimeout)
		}
		reply, _, err := c.command(commands[i])
		return reply, err
	}

	sender, err := ask(0)
	if err != nil {
		return replies, false, err
	}
	accepted := 0
	for i := range recipients {
		if !pipelining && !sender.Positive() {
			break
		}
		reply, err := ask(i + 1)
		if err != nil {
			return replies, false, err
		}
		if replies[i] = reply; reply.Positive() {
			accepted++
		}
	}
	if !sender.Positive() {
		// What it says about the recipients is only that there is no sender.
		replies, accepted = make([]Reply, len(recipients)), 0
		all(sender)
	}
	if accepted == 0 && !pipelining {
		return replies, false, c.reset()
	}
	data, err := ask(len(commands) - 1)
	if err != nil {
		return replies, false, err
	}
	if data.Code != 354 {
		if data.Positive() {
			data = nonsense(data)
		}
		all(data)
		return replies, false, c.reset()
	}
	if accepted == 0 {
		// It waits for a message for nobody: an empty one, which it refuses (RFC 2920, 3.1).
		c.w.WriteString(".\r\n")
		if err := c.flush(blockTimeout); err != nil {
			return replies, false, err
		}
		_, err := c.answer(endTimeout)
		return replies, false, err
	}
	open := func(reply Reply, sent bool, err error) ([]Reply, bool, error) {
		for i := range replies {
			if replies[i].Positive() {
				replies[i] = reply
			}
		}
		return replies, sent, err
	}
	if err := c.content(m); err != nil {
		c.broken = true
		// Some servers say what is wrong before they close the connection.
		if c.r.Buffered() > 0 || errors.Is(err, errWrite) {
			if reply, failed := c.answer(5 * time.Second); failed == nil && !reply.Positive() {
				return open(reply, false, nil)
			}
		}
		return open(Reply{}, false, err)
	}
	reply, err := c.answer(endTimeout)
	if err == nil && reply.Code/100 == 3 {
		reply = nonsense(reply)
	}
	return open(reply, true, err)
}

// nonsense makes a temporary error of an answer that says yes to something else.
func nonsense(r Reply) Reply {
	return Reply{451, "4.5.0", "The server gave an answer that makes no sense: " + r.String()}
}

// sevenBit gives a message with 8-bit text in a form for a server that only takes 7-bit. There are
// hardly any left, so it is read at once.
func sevenBit(m Message) (Message, error) {
	r, err := m.Open()
	if err != nil {
		return m, err
	}
	data, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return m, err
	}
	data = message.SevenBit(data)
	m.Open = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	m.Size, m.EightBit = int64(len(data)), false
	return m, nil
}

func (c *Client) mail(m Message) string {
	command := "MAIL FROM:<" + m.Sender + ">"
	if _, ok := c.Extension("SIZE"); ok {
		command += " SIZE=" + strconv.FormatInt(m.Size, 10)
	}
	if _, ok := c.Extension("8BITMIME"); ok && m.EightBit {
		command += " BODY=8BITMIME"
	}
	if m.UTF8 {
		command += " SMTPUTF8"
	}
	if _, ok := c.Extension("DSN"); ok {
		if m.HeaderOnly {
			command += " RET=HDRS"
		}
		if m.EnvelopeID != "" {
			command += " ENVID=" + xtext(m.EnvelopeID)
		}
	}
	return command
}

func (c *Client) rcpt(r Recipient) string {
	command := "RCPT TO:<" + r.Address + ">"
	if _, ok := c.Extension("DSN"); ok {
		if r.Notify != "" {
			command += " NOTIFY=" + r.Notify
		}
		if kind, address, ok := strings.Cut(r.Original, ";"); ok {
			command += " ORCPT=" + kind + ";" + xtext(address)
		}
	}
	return command
}

// xtext is how a value is written in a command (RFC 3461, 4).
func xtext(s string) string {
	var out strings.Builder
	for _, b := range []byte(s) {
		if b > ' ' && b < 0x7f && b != '+' && b != '=' {
			out.WriteByte(b)
		} else {
			fmt.Fprintf(&out, "+%02X", b)
		}
	}
	return out.String()
}

func (c *Client) reset() error {
	_, _, err := c.command("RSET")
	return err
}

// errWrite: the server does not take more of the message.
var errWrite = errors.New("writing the message failed")

// content writes the message and the dot below it.
func (c *Client) content(m Message) error {
	r, err := m.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	buffer := make([]byte, 64<<10)
	// The start of a line, and a line break: where a dot gets another one.
	last := []byte("\r\n")
	for {
		n, err := r.Read(buffer)
		if n > 0 {
			c.conn.SetDeadline(time.Now().Add(blockTimeout))
			if failed := c.stuff(buffer[:n], last); failed != nil {
				return fmt.Errorf("%w: %w", errWrite, failed)
			}
			last = append(last, buffer[max(0, n-2):n]...)
			last = last[len(last)-2:]
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	end := ".\r\n"
	if string(last) != "\r\n" {
		end = "\r\n.\r\n"
	}
	c.w.WriteString(end)
	if err := c.flush(blockTimeout); err != nil {
		return fmt.Errorf("%w: %w", errWrite, err)
	}
	return nil
}

// stuff writes a piece of the content, with a dot more on each line that starts with one.
// last is what came before it.
func (c *Client) stuff(b, last []byte) error {
	if b[0] == '.' && string(last) == "\r\n" || len(b) > 1 && last[1] == '\r' && b[0] == '\n' && b[1] == '.' {
		at := bytes.IndexByte(b, '.')
		c.w.Write(b[:at])
		c.w.WriteByte('.')
		c.w.WriteByte('.')
		b = b[at+1:]
	}
	for {
		at := bytes.Index(b, []byte("\r\n."))
		if at < 0 {
			_, err := c.w.Write(b)
			return err
		}
		c.w.Write(b[:at+3])
		if err := c.w.WriteByte('.'); err != nil {
			return err
		}
		b = b[at+3:]
	}
}

// command sends a command and gives the answer, also as its lines without the codes.
func (c *Client) command(line string) (Reply, []string, error) {
	if c.goodbye.Code != 0 {
		return c.goodbye, nil, nil
	}
	c.w.WriteString(line + "\r\n")
	if err := c.flush(commandTimeout); err != nil {
		return Reply{}, nil, err
	}
	return c.lines(commandTimeout)
}

func (c *Client) flush(timeout time.Duration) error {
	c.conn.SetDeadline(time.Now().Add(timeout))
	err := c.w.Flush()
	c.broken = c.broken || err != nil
	return err
}

func (c *Client) answer(timeout time.Duration) (Reply, error) {
	reply, _, err := c.lines(timeout)
	return reply, err
}

func (c *Client) lines(timeout time.Duration) (reply Reply, lines []string, err error) {
	if c.goodbye.Code != 0 {
		return c.goodbye, nil, nil
	}
	defer func() {
		if c.broken = c.broken || err != nil; err == nil && reply.Code == 421 {
			c.broken, c.goodbye = true, reply
		}
	}()
	c.conn.SetDeadline(time.Now().Add(timeout))
	for {
		line, err := c.r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return Reply{}, nil, err
		}
		line = bytes.TrimRight(line, "\r\n")
		code, err := strconv.Atoi(string(line[:min(3, len(line))]))
		if err != nil || code < 200 || code > 599 || len(line) > 3 && line[3] != ' ' && line[3] != '-' || reply.Code != 0 && reply.Code != code || len(lines) == maxLines {
			return Reply{}, nil, fmt.Errorf("the server gave an answer that makes no sense: %.100q", line)
		}
		reply.Code = code
		text := clean(string(line[min(4, len(line)):]))
		lines = append(lines, text)
		if enhanced, rest := cutEnhanced(text, code); enhanced != "" {
			reply.Enhanced, text = enhanced, rest
		}
		if text != "" && len(reply.Text)+len(text) < maxText {
			reply.Text = strings.TrimSpace(reply.Text + " " + text)
		}
		if len(line) <= 3 || line[3] == ' ' {
			return reply, lines, nil
		}
	}
}

// cutEnhanced takes a code such as 5.1.1 from the start of a line.
func cutEnhanced(text string, code int) (enhanced, rest string) {
	first, rest, _ := strings.Cut(text, " ")
	parts := strings.Split(first, ".")
	if len(parts) != 3 || parts[0] != strconv.Itoa(code/100) {
		return "", text
	}
	for _, part := range parts {
		if n, err := strconv.Atoi(part); err != nil || n < 0 || n > 999 || len(part) > 3 {
			return "", text
		}
	}
	return first, rest
}

// clean makes a text of a server fit to write in a log and in a message.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}
