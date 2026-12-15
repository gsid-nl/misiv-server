// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package mx

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServer answers over UDP and TCP, with what records has for a kind and a name.
func dnsServer(t *testing.T, records map[string][]dnsmessage.ResourceBody) string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { tcp.Close(); udp.Close() })
	answer := func(packet []byte, overUDP bool) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(packet); err != nil {
			t.Error(err)
			return nil
		}
		q := m.Questions[0]
		name := q.Name.String()
		out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, AuthenticData: m.AuthenticData && !strings.HasPrefix(name, "unsigned.")}, Questions: m.Questions}
		list, ok := records[strings.TrimPrefix(q.Type.String(), "Type")+" "+name]
		switch {
		case strings.HasPrefix(name, "broken."):
			out.RCode = dnsmessage.RCodeServerFailure
		case strings.HasPrefix(name, "gone."):
			out.RCode = dnsmessage.RCodeNameError
		case strings.HasPrefix(name, "large.") && overUDP:
			out.Truncated = true
		case ok:
			for _, body := range list {
				kind := q.Type
				if _, alias := body.(*dnsmessage.CNAMEResource); alias {
					kind = dnsmessage.TypeCNAME
				}
				out.Answers = append(out.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: kind, Class: dnsmessage.ClassINET}, Body: body})
			}
		}
		b, err := out.Pack()
		if err != nil {
			t.Error(err)
		}
		return b
	}
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			reply := answer(buffer[:n], true)
			// First what somebody else makes of it, without knowing the number of the question.
			forged := slices.Clone(reply)
			forged[0]++
			udp.WriteTo(forged, from)
			udp.WriteTo([]byte("rubbish"), from)
			udp.WriteTo(reply, from)
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			size := make([]byte, 2)
			io.ReadFull(conn, size)
			packet := make([]byte, binary.BigEndian.Uint16(size))
			io.ReadFull(conn, packet)
			reply := answer(packet, false)
			conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
			conn.Close()
		}
	}()
	return tcp.Addr().String()
}

func TestResolver(t *testing.T) {
	name := dnsmessage.MustNewName
	server := dnsServer(t, map[string][]dnsmessage.ResourceBody{
		"MX example.org.":          {&dnsmessage.MXResource{Pref: 10, MX: name("MX.Example.org.")}, &dnsmessage.MXResource{Pref: 5, MX: name("a.example.org.")}},
		"MX large.example.org.":    {&dnsmessage.MXResource{Pref: 1, MX: name("a.example.org.")}},
		"MX unsigned.example.org.": {&dnsmessage.MXResource{Pref: 1, MX: name(".")}},
		"A mx.example.org.":        {&dnsmessage.CNAMEResource{CNAME: name("b.example.org.")}, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}},
		"AAAA mx.example.org.":     {&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}},
		"TXT example.org.":         {&dnsmessage.TXTResource{TXT: []string{"v=STSv1;", " id=1"}}},
		"52 _25._tcp.example.org.": {&dnsmessage.UnknownResource{Type: typeTLSA, Data: []byte{3, 1, 1, 0xab, 0xcd}}, &dnsmessage.UnknownResource{Type: typeTLSA, Data: []byte{3}}},
	})
	r := &Resolver{Servers: []string{"127.0.0.1:1", server}, TrustAD: true}
	ctx := t.Context()

	list, secure, err := r.MX(ctx, "example.org")
	if err != nil || !secure || !slices.Equal(list, []Record{{"mx.example.org", 10}, {"a.example.org", 5}}) {
		t.Errorf("MX: %v, %v, %v", list, secure, err)
	}
	if list, _, err := r.MX(ctx, "large.example.org"); err != nil || len(list) != 1 {
		t.Errorf("over TCP: %v, %v", list, err)
	}
	if list, secure, err := r.MX(ctx, "unsigned.example.org"); err != nil || secure || !slices.Equal(list, []Record{{"", 1}}) {
		t.Errorf("without DNSSEC: %v, %v, %v", list, secure, err)
	}
	if list, secure, err := r.MX(ctx, "nothing.example.org"); err != nil || !secure || len(list) != 0 {
		t.Errorf("no records: %v, %v, %v", list, secure, err)
	}
	if _, _, err := r.MX(ctx, "gone.example.org"); !errors.Is(err, ErrNoName) {
		t.Errorf("no such name: %v", err)
	}
	if _, _, err := r.MX(ctx, "broken.example.org"); err == nil || errors.Is(err, ErrNoName) {
		t.Errorf("broken: %v", err)
	}
	if _, _, err := r.MX(ctx, strings.Repeat("a", 300)); err == nil {
		t.Error("a name that is too long")
	}
	if ips, secure, err := r.Addresses(ctx, "mx.example.org"); err != nil || !secure || len(ips) != 2 || ips[0].String() != "192.0.2.1" || ips[1].String() != "2001:db8::1" {
		t.Errorf("addresses: %v, %v, %v", ips, secure, err)
	}
	if texts, err := r.TXT(ctx, "example.org"); err != nil || len(texts) != 1 || texts[0] != "v=STSv1; id=1" {
		t.Errorf("TXT: %q, %v", texts, err)
	}
	if list, secure, err := r.TLSA(ctx, "_25._tcp.example.org"); err != nil || !secure || len(list) != 1 || list[0].Usage != 3 || string(list[0].Data) != "\xab\xcd" {
		t.Errorf("TLSA: %v, %v, %v", list, secure, err)
	}
	r.TrustAD = false
	if _, secure, _ := r.MX(ctx, "example.org"); secure {
		t.Error("DNSSEC of a server that is not trusted")
	}
}

func TestReadResolvConf(t *testing.T) {
	for text, want := range map[string]Resolver{
		"nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch example.com\n": {[]string{"127.0.0.53:53"}, true},
		"nameserver 127.0.0.1\nnameserver ::1\n":                              {[]string{"127.0.0.1:53", "[::1]:53"}, true},
		"# x\nnameserver 192.0.2.1\nnameserver 127.0.0.1\n":                   {[]string{"192.0.2.1:53", "127.0.0.1:53"}, false},
		"nameserver 192.0.2.1\noptions trust-ad\n":                            {[]string{"192.0.2.1:53"}, true},
		"": {[]string{"127.0.0.1:53"}, true},
	} {
		r, err := readResolvConf(strings.NewReader(text))
		if err != nil || !slices.Equal(r.Servers, want.Servers) || r.TrustAD != want.TrustAD {
			t.Errorf("%q: got %+v, %v", text, r, err)
		}
	}
}
