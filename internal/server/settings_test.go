// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gsid-nl/misiv-server/internal/config"
)

// The admin API gets the settings as they are now, and never the password of the other filter.
func TestSpamSettings(t *testing.T) {
	s := &Server{}
	c := config.Config{FilterURL: "http://misiv:secret@127.0.0.1:11334/", NewDomainDays: 7, TrustedNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	s.current.Store(&c)
	got := s.spamSettings()
	if got.Filter != "http://127.0.0.1:11334/" || got.NewDomainDays != 7 || !slices.Equal(got.TrustedNetworks, []string{"192.0.2.0/24"}) {
		t.Errorf("got %+v", got)
	}
	c2 := config.Config{YoungDomainDays: 30}
	s.current.Store(&c2)
	if got := s.spamSettings(); got.Filter != "" || got.YoungDomainDays != 30 {
		t.Errorf("after reading them again: %+v", got)
	}
}
