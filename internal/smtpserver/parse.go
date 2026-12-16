// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package smtpserver

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What an address and the parameters for reports may have at most (RFC 3461, 4.2 and 4.4).
const (
	maxAddress    = 320
	maxEnvelopeID = 100
	maxOriginal   = 500
)

var (
	errAddress     = Reply(553, 5, 1, 3, "This is not a valid address")
	errNeedsUTF8   = Reply(553, 5, 6, 7, "An address with characters outside ASCII needs SMTPUTF8")
	errParameter   = Reply(501, 5, 5, 4, "A parameter has a value that is not possible")
	errNoParameter = Reply(555, 5, 5, 4, "This server does not know a parameter of the command")
)

// cutPrefix is strings.CutPrefix for text in any case.
func cutPrefix(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// path reads what comes after FROM: or TO:, an address between < and > and parameters. Some
// programs leave out the brackets, or have a space before the address. The address is empty
// for <>.
func path(s string) (address string, parameters map[string]string, err error) {
	s = strings.TrimLeft(s, " ")
	inside, bracket := strings.CutPrefix(s, "<")
	end := unquoted(inside, ">")
	if !bracket {
		end = unquoted(inside, " ")
		if inside == "" {
			return "", nil, errAddress
		}
	}
	rest := ""
	switch {
	case end >= 0 && bracket:
		inside, rest = inside[:end], inside[end+1:]
		if rest != "" && rest[0] != ' ' {
			return "", nil, errAddress
		}
	case end >= 0:
		inside, rest = inside[:end], inside[end:]
	case bracket:
		return "", nil, errAddress
	}
	if inside != "" || !bracket {
		if inside, err = mailbox(inside); err != nil {
			return "", nil, err
		}
	}
	parameters = map[string]string{}
	for _, field := range strings.Fields(rest) {
		name, value, _ := strings.Cut(field, "=")
		name = strings.ToUpper(name)
		if _, twice := parameters[name]; twice {
			return "", nil, errParameter
		}
		parameters[name] = value
	}
	return inside, parameters, nil
}

// unquoted gives the place of a byte that is not in a quoted part, or -1.
func unquoted(s, b string) int {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch {
		case quoted && s[i] == '\\':
			i++
		case s[i] == '"':
			quoted = !quoted
		case !quoted && s[i] == b[0]:
			return i
		}
	}
	return -1
}

// mailbox checks an address. What it gives has nothing that can end a header field or an
// address in another command, so it is safe to pass on. Only the server of the address
// knows whether the part before the @ is right, so that can have dots in odd places.
func mailbox(s string) (string, error) {
	// A route is what an address began with long ago: <@relay.example:ada@example.com>.
	if strings.HasPrefix(s, "@") {
		_, s, _ = strings.Cut(s, ":")
	}
	at := unquoted(s, "@")
	if at < 0 && strings.EqualFold(s, "postmaster") {
		return s, nil
	}
	if at < 1 || len(s) > maxAddress {
		return "", errAddress
	}
	local, domain := s[:at], s[at+1:]
	if local[0] == '"' {
		content, ok := unquote(local)
		if !ok {
			return "", errAddress
		}
		// "ada"@example.com is ada@example.com.
		if atom(content) {
			local = content
		}
	} else if !atom(local) {
		return "", errAddress
	}
	if !validDomain(domain) {
		return "", errAddress
	}
	return local + "@" + domain, nil
}

// atom tells whether the part before the @ needs no quotes.
func atom(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return strings.ContainsRune("\"(),:;<>@[\\] ", r) || unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

// unquote gives what is in a quoted part, which must be all of s.
func unquote(s string) (string, bool) {
	var content strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return content.String(), i == len(s)-1
		case '\\':
			if i++; i == len(s) {
				return "", false
			}
		}
		content.WriteByte(s[i])
	}
	return "", false
}

// validDomain takes a name, or an address such as [192.0.2.1].
func validDomain(s string) bool {
	if literal, ok := strings.CutPrefix(s, "["); ok {
		literal, ok = strings.CutSuffix(literal, "]")
		return ok && literal != "" && !strings.ContainsFunc(literal, func(r rune) bool { return !letterOrDigit(r) && !strings.ContainsRune(":.-", r) })
	}
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !letterOrDigit(r) && !strings.ContainsRune(".-_", r) && (r < utf8.RuneSelf || unicode.IsSpace(r) || unicode.IsControl(r))
	})
}

func letterOrDigit(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// mailOptions reads the parameters of MAIL. With login are those that are only offered to
// people.
func mailOptions(parameters map[string]string, login bool) (o MailOptions, err error) {
	for name, value := range parameters {
		ok := false
		switch {
		case name == "SIZE":
			o.Size, ok = number(value)
		case name == "BODY":
			value = strings.ToUpper(value)
			ok = value == "7BIT" || value == "8BITMIME"
		case name == "SMTPUTF8":
			o.UTF8, ok = true, value == ""
		case name == "RET" && login:
			value = strings.ToUpper(value)
			o.HeaderOnly, ok = value == "HDRS", value == "HDRS" || value == "FULL"
		case name == "ENVID" && login:
			o.EnvelopeID, ok = xtext(value)
			ok = ok && value != "" && len(o.EnvelopeID) <= maxEnvelopeID
		case name == "AUTH" && login:
			// Who wrote the message, according to a server that passes it on (RFC 4954, 5). Here
			// that is who logged in.
			ok = true
		default:
			return o, errNoParameter
		}
		if !ok {
			return o, errParameter
		}
	}
	return o, nil
}

// rcptOptions reads the parameters of RCPT.
func rcptOptions(parameters map[string]string, login bool) (o RcptOptions, err error) {
	for name, value := range parameters {
		ok := false
		switch {
		case name == "NOTIFY" && login:
			o.Notify, ok = notify(value)
		case name == "ORCPT" && login && !ascii(value):
			// RFC 6533 has a form for these that few servers read, so the next one gets none.
			ok = true
		case name == "ORCPT" && login:
			kind, address, _ := strings.Cut(value, ";")
			address, ok = xtext(address)
			o.Original = kind + ";" + address
			ok = ok && atom(kind) && address != "" && len(o.Original) <= maxOriginal
		default:
			return o, errNoParameter
		}
		if !ok {
			return o, errParameter
		}
	}
	return o, nil
}

func notify(s string) (*Notify, bool) {
	n := &Notify{}
	if strings.EqualFold(s, "NEVER") {
		return n, true
	}
	for word := range strings.SplitSeq(strings.ToUpper(s), ",") {
		switch word {
		case "SUCCESS":
			n.Success = true
		case "FAILURE":
			n.Failure = true
		case "DELAY":
			n.Delay = true
		default:
			return nil, false
		}
	}
	return n, true
}

// number reads digits, without a sign.
func number(s string) (int64, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// xtext decodes +2B to + (RFC 3461, 4). The result is printable ASCII.
func xtext(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			if i+2 >= len(s) {
				return "", false
			}
			n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			c = byte(n)
			i += 2
		}
		if c < ' ' || c > '~' {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}
