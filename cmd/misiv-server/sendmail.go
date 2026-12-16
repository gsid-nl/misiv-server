// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The exit codes of sendmail, from sysexits.h. Some programs look at them.
const (
	exitUsage       = 64
	exitUnavailable = 69
	exitTryAgain    = 75
)

// sendmail is this program under the name sendmail. Programs on the machine have always given
// their mail to a command with that name, whatever the mail server is: the message comes in on
// standard input, and the recipients are arguments, or in the header with -t.
func sendmail(socket string, args []string, in io.Reader, errs io.Writer) int {
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(errs, "sendmail: "+format+"\n", a...)
		return code
	}
	query := url.Values{}
	dotEnds := true
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			query["to"] = append(query["to"], args...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			query.Add("to", arg)
			continue
		}
	options:
		for j := 1; j < len(arg); j++ {
			rest := arg[j+1:]
			switch arg[j] {
			case 't':
				query.Set("header", "")
			case 'i':
				dotEnds = false
			case 'o':
				// -oi is -i. The others, such as -oem, are about how to tell of errors.
				if rest == "i" {
					dotEnds = false
				}
				break options
			case 'b':
				switch rest {
				case "m": // what it does anyway
				case "i":
					return 0 // newaliases, and there are no files with aliases
				default:
					return fail(exitUsage, "%s: this command can only send a message", arg)
				}
				break options
			case 'q':
				return 0 // try the queue again, which the server does by itself
			case 'f', 'r', 'F', 'B', 'N', 'R', 'V', 'h', 'L', 'O', 'p', 'X', 'A', 'C':
				// These have a value, in the same argument or in the next. Only the name counts: the
				// server decides who the sender is.
				if rest == "" && len(args) > 0 {
					rest, args = args[0], args[1:]
				}
				if arg[j] == 'F' {
					query.Set("name", rest)
				}
				break options
			}
		}
	}
	if dotEnds {
		in = &untilDot{r: bufio.NewReader(in)}
	}

	client := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	resp, err := client.Post("http://localhost/?"+query.Encode(), "message/rfc822", in)
	if err != nil {
		var failed *net.OpError
		if errors.As(err, &failed) && failed.Op == "dial" {
			return fail(exitTryAgain, "the mail server does not take mail of this machine: is misiv-server running, with MISIV_SENDMAIL_ACCOUNT set?")
		}
		return fail(exitTryAgain, "%v", err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 10_000))
	switch {
	case resp.StatusCode == http.StatusOK:
		return 0
	case resp.StatusCode < 500:
		return fail(exitUnavailable, "%s", strings.TrimSpace(string(answer)))
	}
	return fail(exitTryAgain, "%s", strings.TrimSpace(string(answer)))
}

// untilDot reads up to a line with only a dot, which is how a person who types a message ends it.
type untilDot struct {
	r    *bufio.Reader
	line []byte
	done bool
	// inside: the last part was not the end of a line.
	inside bool
}

func (u *untilDot) Read(p []byte) (int, error) {
	for len(u.line) == 0 {
		if u.done {
			return 0, io.EOF
		}
		line, err := u.r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if !errors.Is(err, io.EOF) {
				return 0, err
			}
			u.done = true
		}
		if !u.inside && string(bytes.TrimRight(line, "\r\n")) == "." {
			u.done = true
			return 0, io.EOF
		}
		u.inside = errors.Is(err, bufio.ErrBufferFull)
		u.line = line
	}
	n := copy(p, u.line)
	u.line = u.line[n:]
	return n, nil
}
