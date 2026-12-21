// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package clients keeps which mail programs the accounts log in with, and how they connect: the
// program and its version, the system it runs on, the protocol, the encryption and whether it
// came over IPv4 or IPv6. Code counts a login with Seen; every minute Run writes what that minute
// brought to the database, per account and per day (see store.AddClients), as package stats
// does with its numbers. No IP address is kept.
//
// A program says what it is with ID in IMAP, with User-Agent in JMAP, and with User-Agent or
// X-Mailer in the header of a message that it sends. ManageSieve has no way to say it.
package clients

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

// The protocols.
const (
	IMAP        = "imap"
	JMAP        = "jmap"
	Submission  = "submission"
	ManageSieve = "managesieve"
)

// How a client connected: encrypted from the start, after STARTTLS, or not.
const (
	TLS      = "tls"
	StartTLS = "starttls"
	None     = "none"
)

// The longest values that are kept; what is longer is cut off.
const (
	maxProgram = 64
	maxShort   = 32
	maxKind    = 16
	maxTLS     = 8
)

// maxSeen is how many clients wait at most when the database is away: the rest is lost.
const maxSeen = 100_000

var (
	mu   sync.Mutex
	seen = map[store.ClientLogins]int64{}
)

// Seen counts a login of an account with a client.
func Seen(account uint64, c store.Client) {
	if account == 0 {
		return
	}
	c = fit(c)
	k := store.ClientLogins{Account: account, Client: c}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) < maxSeen || seen[k] != 0 {
		seen[k]++
	}
}

// Take gives the logins since the last time, and starts again from nothing.
func Take() []store.ClientLogins {
	mu.Lock()
	defer mu.Unlock()
	list := make([]store.ClientLogins, 0, len(seen))
	for k, n := range seen {
		k.Logins = n
		list = append(list, k)
	}
	clear(seen)
	return list
}

// putBack counts again what could not be written.
func putBack(list []store.ClientLogins) {
	mu.Lock()
	defer mu.Unlock()
	for _, l := range list {
		n := l.Logins
		l.Logins = 0
		if len(seen) < maxSeen || seen[l] != 0 {
			seen[l] += n
		}
	}
}

// Store is where the logins go.
type Store interface {
	AddClients(ctx context.Context, day time.Time, list []store.ClientLogins) error
}

// Run writes the logins at the end of every minute, until ctx ends. Call Write once more when
// everything else has stopped.
func Run(ctx context.Context, s Store, log *slog.Logger) {
	for {
		now := time.Now()
		timer := time.NewTimer(now.Truncate(time.Minute).Add(time.Minute).Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		Write(ctx, s, log)
	}
}

// Write writes the logins, for the day of the minute that is just over. When that fails they are
// written the next time.
func Write(ctx context.Context, s Store, log *slog.Logger) {
	list := Take()
	if len(list) == 0 {
		return
	}
	if err := s.AddClients(ctx, time.Now().Add(-time.Second), list); err != nil {
		log.Error("writing the mail programs failed", "error", err)
		putBack(list)
	}
}

// Connection is a client of a protocol, with how it connected: state is nil without
// encryption, and implicit tells that it was there from the start (ports 993 and 465).
func Connection(protocol string, ip netip.Addr, implicit bool, state *tls.ConnectionState) store.Client {
	c := store.Client{Protocol: protocol, Security: None, IPVersion: 6}
	if ip.Unmap().Is4() {
		c.IPVersion = 4
	}
	if state != nil {
		c.Security, c.TLSVersion = StartTLS, strings.TrimPrefix(tls.VersionName(state.Version), "TLS ")
		if implicit {
			c.Security = TLS
		}
	}
	return c
}

// FromID fills in the program from what it said with ID in IMAP (RFC 2971): the fields name,
// version, os and os-version, with the names in lower case.
func FromID(c *store.Client, fields map[string]string) {
	c.Program, c.Version = programName(fields["name"]), firstWord(fields["version"])
	c.OS, c.OSVersion = system(fields["os"]), firstWord(fields["os-version"])
	if c.OS == "" {
		c.OS = systemOfProgram(c.Program)
	}
}

// programs are the names here of programs that call themselves otherwise with ID.
var programs = map[string]string{
	"com.apple.email.maild": "Apple Mail",
	"Outlook-iOS":           "Outlook for iOS",
	"Outlook-Android":       "Outlook for Android",
}

// programName gives the name of a program as it says with ID, without a version after a slash:
// Outlook for iOS for Outlook-iOS/2.0.
func programName(name string) string {
	name = text(name, maxProgram)
	if before, _, ok := strings.Cut(name, "/"); ok && before != "" {
		name = before
	}
	if known, ok := programs[name]; ok {
		return known
	}
	return name
}

// product is a name with a version, such as Thunderbird/128.5.0.
type product struct{ name, version string }

// browsers are the programs that a User-Agent can name besides others, as Chrome also says
// Safari: the first that is in it is the one. The name is what it is called here.
var browsers = []product{
	{"Thunderbird", "Thunderbird"}, {"Edg", "Edge"}, {"EdgA", "Edge"}, {"EdgiOS", "Edge"}, {"OPR", "Opera"},
	{"SamsungBrowser", "Samsung Internet"}, {"Firefox", "Firefox"}, {"FxiOS", "Firefox"}, {"CriOS", "Chrome"},
	{"Chrome", "Chrome"}, {"Safari", "Safari"},
}

// FromUserAgent fills in the program from a User-Agent, of HTTP or in a message, or from an
// X-Mailer: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Thunderbird/128.5.0,
// Misiv/0.8.21, Microsoft Outlook 16.0 or iPhone Mail (22B91).
func FromUserAgent(c *store.Client, agent string) {
	agent = strings.TrimSpace(clean(agent))
	var products []product
	var comments, words []string
	for rest := agent; rest != ""; {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			break
		}
		if rest[0] == '(' {
			end := strings.IndexByte(rest, ')')
			if end < 0 {
				comments = append(comments, rest[1:])
				break
			}
			comments = append(comments, rest[1:end])
			rest = rest[end+1:]
			continue
		}
		end := strings.IndexAny(rest, " (")
		if end < 0 {
			end = len(rest)
		}
		word := rest[:end]
		rest = rest[end:]
		words = append(words, word)
		if name, version, ok := strings.Cut(word, "/"); ok && name != "" {
			products = append(products, product{name, version})
		}
	}
	for _, comment := range comments {
		if c.OS, c.OSVersion = systemOf(comment); c.OS != "" {
			break
		}
	}
	version := func(name string) (string, bool) {
		for _, p := range products {
			if p.name == name {
				return p.version, true
			}
		}
		return "", false
	}
	switch {
	case len(products) > 0 && products[0].name == "Mozilla":
		for _, b := range browsers {
			if v, ok := version(b.name); ok {
				if b.name == "Safari" {
					if real, ok := version("Version"); ok {
						v = real
					}
				}
				c.Program, c.Version = b.version, firstWord(v)
				break
			}
		}
	case len(products) > 0 && words[0] == products[0].name+"/"+products[0].version:
		c.Program, c.Version = text(products[0].name, maxProgram), firstWord(products[0].version)
	default:
		// Words of a name, and then a version: Microsoft Outlook 16.0, Roundcube Webmail/1.6.9 or
		// Apple Mail (2.3826).
		var name []string
		for _, w := range words {
			if w[0] >= '0' && w[0] <= '9' {
				c.Version = firstWord(w)
				break
			}
			if last, version, ok := strings.Cut(w, "/"); ok {
				name, c.Version = append(name, last), firstWord(version)
				break
			}
			name = append(name, w)
		}
		c.Program = text(strings.Join(name, " "), maxProgram)
		if c.Version == "" && len(comments) > 0 && c.OS == "" {
			c.Version = firstWord(comments[0])
		}
	}
	if c.OS == "" {
		c.OS = systemOfProgram(c.Program)
	}
}

// windows are the versions of Windows NT by their names. Windows 11 says it is 10.0 too.
var windows = map[string]string{"10.0": "10/11", "6.3": "8.1", "6.2": "8", "6.1": "7", "6.0": "Vista", "5.1": "XP"}

// systemOf gives the system and its version from a comment in a User-Agent, such as
// (Windows NT 10.0; Win64; x64) or (iPhone; CPU iPhone OS 17_1 like Mac OS X).
func systemOf(comment string) (string, string) {
	parts := strings.Split(comment, ";")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	after := func(prefix string) (string, bool) {
		for _, p := range parts {
			if i := strings.Index(p, prefix); i >= 0 {
				return dotted(firstWord(strings.TrimSpace(p[i+len(prefix):]))), true
			}
		}
		return "", false
	}
	if v, ok := after("iPhone OS "); ok {
		return "iOS", v
	}
	if v, ok := after("CPU OS "); ok {
		return "iPadOS", v
	}
	if v, ok := after("Android"); ok {
		return "Android", v
	}
	if v, ok := after("Windows NT "); ok {
		if name, known := windows[v]; known {
			v = name
		}
		return "Windows", v
	}
	if v, ok := after("Mac OS X"); ok {
		return "macOS", v
	}
	if _, ok := after("CrOS"); ok {
		return "ChromeOS", ""
	}
	for _, p := range parts {
		if strings.HasPrefix(p, "Linux") || p == "X11" || strings.Contains(p, "Ubuntu") || strings.Contains(p, "Fedora") {
			return "Linux", ""
		}
		if strings.HasPrefix(p, "Windows") {
			return "Windows", ""
		}
	}
	return "", ""
}

// system gives the usual name of a system that a program names.
func system(name string) string {
	name = text(name, maxShort)
	lower := strings.ToLower(name)
	switch {
	case lower == "":
		return ""
	case strings.Contains(lower, "ipados"):
		return "iPadOS"
	case lower == "ios" || strings.Contains(lower, "iphone"):
		return "iOS"
	case strings.Contains(lower, "mac") || strings.Contains(lower, "os x") || strings.Contains(lower, "darwin"):
		return "macOS"
	case strings.Contains(lower, "windows"):
		return "Windows"
	case strings.Contains(lower, "android"):
		return "Android"
	case strings.Contains(lower, "chrome os") || strings.Contains(lower, "chromeos"):
		return "ChromeOS"
	case strings.Contains(lower, "linux"):
		return "Linux"
	}
	return name
}

// systemOfProgram gives the system that a program only runs on, or "".
func systemOfProgram(program string) string {
	switch {
	case strings.HasPrefix(program, "iPhone Mail"), program == "Outlook for iOS":
		return "iOS"
	case program == "Outlook for Android":
		return "Android"
	case strings.HasPrefix(program, "iPad Mail"):
		return "iPadOS"
	case program == "Apple Mail" || strings.HasPrefix(program, "Mac OS X Mail") || strings.HasPrefix(program, "macOS Mail"):
		return "macOS"
	}
	return ""
}

// firstWord gives the first word of a version, without brackets: 18.1.1 of 18.1.1 (22B91).
func firstWord(s string) string {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(clean(s)), "()[]"))
	if i := strings.IndexAny(s, " ;,()"); i >= 0 {
		s = s[:i]
	}
	return text(s, maxShort)
}

// dotted gives 17.1 for 17_1.
func dotted(version string) string { return strings.ReplaceAll(version, "_", ".") }

// clean gives text with only the printable characters of ASCII.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
}

// text gives clean text of at most max bytes, with single spaces.
func text(s string, max int) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	if len(s) > max {
		s = strings.TrimSpace(s[:max])
	}
	return s
}

// fit cuts every field of a client to what fits in the database.
func fit(c store.Client) store.Client {
	c.Protocol, c.Security, c.TLSVersion = text(c.Protocol, maxKind), text(c.Security, maxKind), text(c.TLSVersion, maxTLS)
	c.Program, c.Version = text(c.Program, maxProgram), text(c.Version, maxShort)
	c.OS, c.OSVersion = text(c.OS, maxShort), text(c.OSVersion, maxShort)
	return c
}
