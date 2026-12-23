// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"net/http"

	"github.com/gsid-nl/misiv-server/internal/bayes"
)

// SpamSettings are the settings of the server for spam, as it goes by them now.
type SpamSettings struct {
	// Blocklists refuse mail from a server on them, JunkBlocklists take it for spam, and
	// DomainBlocklists take mail with a domain on them in it for spam.
	Blocklists, JunkBlocklists, DomainBlocklists []string
	// Filter is the address of the other filter, without a password, and Clamd that of ClamAV;
	// empty is none.
	Filter, Clamd string
	// Attachments is refuse, junk or accept, for an attachment that can harm a computer.
	Attachments string
	// NewDomainDays, YoungDomainDays and HistoryDays are 0 when that is not done.
	NewDomainDays, YoungDomainDays, HistoryDays int
	// RecipientsPerHour is how many an account may send to in an hour, unless it has its own; 0 is
	// no limit.
	RecipientsPerHour int
	MaxMessageBytes   int64
	TrustedARCSealers []string
	TrustedNetworks   []string
}

// spamSettings gives the settings of the server for spam, how the filters judge and what they
// learned.
func (h *handler) spamSettings(r *http.Request) (answer, error) {
	var s SpamSettings
	if h.Spam != nil {
		s = h.Spam()
	}
	filters, err := h.Store.SpamFilters(r.Context())
	if err != nil {
		return answer{}, err
	}
	list := func(l []string) []string {
		if l == nil {
			return []string{}
		}
		return l
	}
	counts := func(spam, ham int) map[string]int { return map[string]int{"spam": spam, "ham": ham} }
	return answer{http.StatusOK, map[string]any{
		"blocklists": list(s.Blocklists), "junkBlocklists": list(s.JunkBlocklists), "domainBlocklists": list(s.DomainBlocklists),
		"filter": optional(s.Filter), "clamd": optional(s.Clamd), "attachments": s.Attachments,
		"newDomainDays": s.NewDomainDays, "youngDomainDays": s.YoungDomainDays, "historyDays": s.HistoryDays,
		"recipientsPerHour": s.RecipientsPerHour, "maxMessageBytes": s.MaxMessageBytes,
		"trustedArcSealers": list(s.TrustedARCSealers), "trustedNetworks": list(s.TrustedNetworks),
		"scores": map[string]float64{"spam": bayes.Spam, "sure": bayes.Sure, "young": bayes.Young},
		"own": map[string]any{
			"needs": counts(bayes.FewestOwnSpam, bayes.FewestOwnHam), "accounts": filters.Accounts, "taught": filters.Taught, "judging": filters.Enough,
		},
		"shared": map[string]any{
			"needs": counts(bayes.FewestSpam, bayes.FewestHam), "learned": counts(int(filters.Shared.Spam), int(filters.Shared.Ham)),
			"judges": filters.Judges, "sharing": filters.Sharing, "most": filters.Most,
		},
	}}, nil
}
