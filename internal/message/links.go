// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import (
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

const (
	// maxLinks is how many different names Links gives.
	maxLinks = 200
	// maxLinkText is how much of one part it reads.
	maxLinkText = 256 << 10
)

// written finds what a mail program makes a link of in a plain text.
var written = regexp.MustCompile(`(?i)\b(?:https?:[/\\]|www\.)[^\s<>"]+`)

// Links gives the names of the servers that the links in a message lead to, each once and as they
// are written there, so a name can be in capitals or not be a name at all. r has the bytes of the
// message. Attachments and messages in the message are left out: whoever reports spam has it there.
func (c *Content) Links(r io.ReaderAt) ([]string, error) {
	var hosts []string
	add := func(link string) {
		if host := linkHost(link); host != "" && len(hosts) < maxLinks && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	var look func(*Part) error
	look = func(p *Part) error {
		for _, part := range p.Parts {
			if err := look(part); err != nil {
				return err
			}
		}
		if !strings.HasPrefix(p.Type, "text/") || p.Disposition == "attachment" {
			return nil
		}
		text, err := p.Text(r, maxLinkText)
		if err != nil {
			return err
		}
		if p.Type == "text/html" {
			linksInHTML(text, add)
			return nil
		}
		for _, link := range written.FindAllString(text, -1) {
			if link[3] == '.' {
				link = "http://" + link
			}
			add(link)
		}
		return nil
	}
	return hosts, look(c.Body)
}

// linksInHTML finds where a page leads to, and what it loads.
func linksInHTML(text string, add func(link string)) {
	tokenizer := html.NewTokenizer(strings.NewReader(text))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			_, more := tokenizer.TagName()
			for more {
				var name, value []byte
				name, value, more = tokenizer.TagAttr()
				switch string(name) {
				case "href", "src", "action", "background":
					add(string(value))
				}
			}
		}
	}
}

// linkHost gives the name of the server in a link to a web page, or nothing. It reads a link as a
// browser does, which makes the best of one that is not quite right.
func linkHost(link string) string {
	link = strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\r', '\n':
			return -1
		case '\\':
			return '/'
		}
		return r
	}, strings.TrimSpace(link))
	scheme, rest, found := strings.Cut(link, ":")
	if !found || !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		// The protocol can be left out.
		if rest, found = strings.CutPrefix(link, "//"); !found {
			return ""
		}
	}
	host := strings.TrimLeft(rest, "/")
	if end := strings.IndexAny(host, "/?#"); end >= 0 {
		host = host[:end]
	}
	// What is before the @ is for who looks at the link: https://bank.example@192.0.2.1/.
	host = host[strings.LastIndexByte(host, '@')+1:]
	if !strings.HasPrefix(host, "[") {
		host, _, _ = strings.Cut(host, ":")
	}
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	return host
}
