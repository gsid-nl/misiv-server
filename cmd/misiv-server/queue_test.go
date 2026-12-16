// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
	"time"

	"github.com/gsid-nl/misiv-server/internal/store"
)

func TestDescribe(t *testing.T) {
	at := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	bob := store.Recipient{Address: "bob@example.org"}
	refused := store.Recipient{Address: "bob@example.org", Reply: "451 4.7.1 Later", Server: "mx.example.org"}
	for _, test := range []struct {
		message  store.WaitingMessage
		delivery store.WaitingDelivery
		want     string
	}{
		{store.WaitingMessage{ID: 7, Sender: "ada@example.com"}, store.WaitingDelivery{Attempts: 2, Recipients: []store.Recipient{refused, bob, bob}},
			"7 of 2026-12-16 12:00 from ada@example.com to bob@example.org and 2 more at example.org: tried 2 times, again at 2026-12-16 13:00. mx.example.org: 451 4.7.1 Later"},
		{store.WaitingMessage{ID: 8, Sender: "eve@example.net", ForwardedFor: "info@example.com"}, store.WaitingDelivery{Recipients: []store.Recipient{bob}},
			"8 of 2026-12-16 12:00 from eve@example.net through info@example.com to bob@example.org: not tried yet, goes at 2026-12-16 13:00"},
		{store.WaitingMessage{ID: 9}, store.WaitingDelivery{Attempts: 1, Recipients: []store.Recipient{{Address: "bob@example.org", Reply: "451 4.4.1 No answer"}}},
			"9 of 2026-12-16 12:00 from the server to bob@example.org: tried 1 time, again at 2026-12-16 13:00. 451 4.4.1 No answer"},
	} {
		test.message.CreatedAt, test.delivery.Domain, test.delivery.NextAttemptAt = at, "example.org", at.Add(time.Hour)
		if got := describe(test.message, test.delivery); got != test.want {
			t.Errorf("got\n%s\nexpected\n%s", got, test.want)
		}
	}
}
