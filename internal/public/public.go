// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package public tells which addresses are on the internet, for names and URLs that somebody else
// gave this server.
package public

import (
	"fmt"
	"net/netip"
	"syscall"
)

// Only is for net.Dialer.Control. It keeps the server from calling a machine in its own network for
// somebody. It looks at the address that is really called, after the name was looked up.
func Only(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !Address(to.Addr()) {
		return fmt.Errorf("%s is not a public address", to.Addr())
	}
	return nil
}

// notPublic are the ranges that are not of one machine on the internet (the registries of IANA for
// special purposes). Those of IPv6 are the ones in 2000::/3, because nothing outside that is public.
var notPublic = func() (list []netip.Prefix) {
	for _, text := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		// 2002::/16 and a part of 2001::/23 lead to an address of IPv4.
		"2001::/23", "2001:db8::/32", "3fff::/20", "2002::/16",
	} {
		list = append(list, netip.MustParsePrefix(text))
	}
	return list
}()

var publicIPv6 = netip.MustParsePrefix("2000::/3")

// Address tells whether an address can be of a machine on the internet.
func Address(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.Is4() && !publicIPv6.Contains(ip) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
