// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package message

import "strings"

// Bodies divides the parts of a message as a client shows them: the ones to show to
// someone who reads text, the ones to show to someone who reads HTML, and the attachments.
// This is the algorithm of RFC 8621, section 4.1.4.
func (c *Content) Bodies() (text, html, attachments []*Part) {
	b := bodies{}
	b.add([]*Part{c.Body}, "mixed", false, true, true)
	return b.text, b.html, b.attachments
}

type bodies struct{ text, html, attachments []*Part }

func isMedia(t string) bool {
	return strings.HasPrefix(t, "image/") || strings.HasPrefix(t, "audio/") || strings.HasPrefix(t, "video/")
}

// add adds the parts of a multipart. toText and toHTML tell which of the two lists the
// parts can go in.
func (b *bodies) add(parts []*Part, multipart string, inAlternative, toText, toHTML bool) {
	texts, htmls := len(b.text), len(b.html)
	for i, part := range parts {
		if part.Multipart() {
			kind := strings.TrimPrefix(part.Type, "multipart/")
			b.add(part.Parts, kind, inAlternative || kind == "alternative", toText, toHTML)
			continue
		}
		// In multipart/related only the first one is shown by itself, and a text with a file
		// name that is not the first one is a file.
		shown := part.Disposition != "attachment" &&
			(part.Type == "text/plain" || part.Type == "text/html" || isMedia(part.Type)) &&
			(i == 0 || multipart != "related" && (isMedia(part.Type) || part.Name() == ""))
		if !shown {
			b.attachments = append(b.attachments, part)
			continue
		}
		if multipart == "alternative" {
			switch {
			case part.Type == "text/plain" && toText:
				b.text = append(b.text, part)
			case part.Type == "text/html" && toHTML:
				b.html = append(b.html, part)
			default:
				b.attachments = append(b.attachments, part)
			}
			continue
		}
		if inAlternative {
			if part.Type == "text/plain" {
				toHTML = false
			}
			if part.Type == "text/html" {
				toText = false
			}
		}
		if toText {
			b.text = append(b.text, part)
		}
		if toHTML {
			b.html = append(b.html, part)
		}
		if (!toText || !toHTML) && isMedia(part.Type) {
			b.attachments = append(b.attachments, part)
		}
	}
	if multipart == "alternative" && toText && toHTML {
		// With one of the two, that one is for both.
		if len(b.text) == texts && len(b.html) > htmls {
			b.text = append(b.text, b.html[htmls:]...)
		} else if len(b.html) == htmls && len(b.text) > texts {
			b.html = append(b.html, b.text[texts:]...)
		}
	}
}

// HasAttachment tells whether there is something to download: not an image that is shown in
// the text.
func (c *Content) HasAttachment() bool {
	_, _, attachments := c.Bodies()
	for _, part := range attachments {
		if part.Disposition == "attachment" || part.Disposition == "" && part.ID == "" {
			return true
		}
	}
	return false
}
