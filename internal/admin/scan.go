// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"errors"
	"io"
	"net/http"
	"net/netip"

	msg "github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/smtpin"
)

// errNoScan is for a server that cannot scan or learn.
var errNoScan = &problem{http.StatusNotImplemented, "not_implemented", "this server cannot judge messages"}

// message reads the message in the body of a request.
func message(r *http.Request) ([]byte, error) {
	content, err := io.ReadAll(r.Body)
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return nil, &problem{http.StatusRequestEntityTooLarge, "too_large", "the message is larger than 25 MB"}
	}
	if err != nil {
		return nil, err
	}
	if len(content) == 0 {
		return nil, invalid("the body is the message, as it came in")
	}
	return content, nil
}

type scanResult struct {
	Outcome string   `json:"outcome"`
	Reasons []string `json:"reasons"`
	Answer  *string  `json:"answer"`
	Author  *string  `json:"author"`
	SPF     struct {
		Result string  `json:"result"`
		Domain *string `json:"domain"`
		Helo   bool    `json:"helo"`
		Reason *string `json:"reason"`
	} `json:"spf"`
	DKIM []scanDKIM `json:"dkim"`
	// DMARC is for the domain in From.
	DMARC struct {
		Result    string  `json:"result"`
		Domain    *string `json:"domain"`
		Forwarded bool    `json:"forwarded"`
	} `json:"dmarc"`
	ARC struct {
		Result string  `json:"result"`
		Reason *string `json:"reason"`
	} `json:"arc"`
	Host    *string       `json:"host"`
	Servers []scanListing `json:"servers"`
	Young   *string       `json:"young"`
	Filter  *string       `json:"filter"`
	Shared  struct {
		Judged bool     `json:"judged"`
		Score  *float64 `json:"score"`
		Limit  float64  `json:"limit"`
		Spam   uint32   `json:"spam"`
		Ham    uint32   `json:"ham"`
	} `json:"shared"`
	Own *float64 `json:"own"`
}

type scanDKIM struct {
	Domain string  `json:"domain"`
	Result string  `json:"result"`
	Reason *string `json:"reason"`
}

type scanListing struct {
	List   string  `json:"list"`
	Reason *string `json:"reason"`
	Refuse bool    `json:"refuse"`
}

// orNone is a result, or none when there is none.
func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// spamScan judges the message in the body as smtp-in does: from the server ip, which said helo,
// with the envelope sender from, to the recipient here to. Without ip SPF is not checked.
func (h *handler) spamScan(r *http.Request) (answer, error) {
	if h.Scan == nil {
		return answer{}, errNoScan
	}
	q := r.URL.Query()
	req := smtpin.ScanRequest{Helo: q.Get("helo"), MailFrom: q.Get("from"), To: q.Get("to")}
	if text := q.Get("ip"); text != "" {
		ip, err := netip.ParseAddr(text)
		if err != nil {
			return answer{}, invalid("ip is an IP address, such as 192.0.2.1")
		}
		req.IP = ip
	}
	var err error
	if req.Content, err = message(r); err != nil {
		return answer{}, err
	}
	res, err := h.Scan(r.Context(), req)
	if errors.Is(err, smtpin.ErrNotHere) {
		return answer{}, invalid("to is a recipient here")
	}
	if err != nil {
		return answer{}, err
	}
	var out scanResult
	out.Outcome, out.Reasons, out.Answer, out.Author = res.Outcome, res.Reasons, optional(res.Answer), optional(res.Author)
	out.SPF.Result, out.SPF.Domain, out.SPF.Helo, out.SPF.Reason = orNone(res.Auth.SPF.Result), optional(res.Auth.SPF.Domain), res.Auth.SPF.Helo, optional(res.Auth.SPF.Reason)
	out.DKIM = make([]scanDKIM, len(res.Auth.DKIM))
	for i, d := range res.Auth.DKIM {
		out.DKIM[i] = scanDKIM{d.Domain, d.Result, optional(d.Reason)}
	}
	out.DMARC.Result, out.DMARC.Domain, out.DMARC.Forwarded = orNone(res.Auth.DMARC.Result), optional(res.Auth.DMARC.Domain), res.Auth.DMARC.Forwarded
	out.ARC.Result, out.ARC.Reason = orNone(res.Auth.ARC.Result), optional(res.Auth.ARC.Reason)
	out.Host = optional(res.Host)
	out.Servers = make([]scanListing, len(res.Servers))
	for i, l := range res.Servers {
		out.Servers[i] = scanListing{l.List, optional(l.Reason), l.Refuse}
	}
	out.Young, out.Filter, out.Own = optional(res.Young), optional(res.Filter), res.Own
	out.Shared.Judged, out.Shared.Limit, out.Shared.Spam, out.Shared.Ham = res.Shared.Judged, res.Shared.Limit, res.Shared.Spam, res.Shared.Ham
	if res.Shared.Judged {
		out.Shared.Score = &res.Shared.Score
	}
	return answer{http.StatusOK, out}, nil
}

// spamLearn has the filter of everybody learn that the message in the body is spam (spam=true) or
// not (spam=false). learned is false when it knew that already.
func (h *handler) spamLearn(r *http.Request) (answer, error) {
	if h.Spooler == nil {
		return answer{}, errNoScan
	}
	var spam bool
	switch r.URL.Query().Get("spam") {
	case "true":
		spam = true
	case "false":
	default:
		return answer{}, invalid("spam is true or false")
	}
	content, err := message(r)
	if err != nil {
		return answer{}, err
	}
	content = msg.CRLF(content)
	spool := h.Spooler.Passing(int64(len(content)))
	defer spool.Close()
	if _, err := spool.Write(content); err != nil {
		return answer{}, err
	}
	learned, err := h.Store.TeachShared(r.Context(), spool, spam)
	if err != nil {
		return answer{}, err
	}
	h.Log.Info("the filter of everybody learned from a message", "spam", spam, "learned", learned)
	return answer{http.StatusOK, map[string]any{"spam": spam, "learned": learned}}, nil
}
