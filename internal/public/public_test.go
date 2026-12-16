// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package public

import (
	"net/netip"
	"testing"
)

func TestOnly(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:10.0.0.1]:443", "[fe80::1%eth0]:443", "nonsense"} {
		if Only("tcp", address, nil) == nil {
			t.Errorf("%s is called", address)
		}
	}
	if err := Only("tcp", "8.8.8.8:443", nil); err != nil {
		t.Error(err)
	}
	for address, want := range map[string]bool{
		"8.8.8.8": true, "9.255.255.255": true, "172.15.0.1": true, "172.32.0.1": true, "192.169.0.1": true, "100.128.0.1": true, "223.255.255.255": true,
		"2a00:1450:4001::1": true, "2600::1": true, "::ffff:8.8.8.8": true, "2001:4860::1": true,
		"0.0.0.0": false, "10.1.2.3": false, "100.64.0.1": false, "127.1.2.3": false, "169.254.169.254": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.1.1": false, "224.0.0.1": false, "255.255.255.255": false, "::": false, "::1": false, "fc00::1": false, "fe80::1": false, "ff02::1": false,
		"::ffff:192.168.1.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false, "2001::1": false, "2001:db8::1": false,
	} {
		if got := Address(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s is public: %v", address, got)
		}
	}
}
