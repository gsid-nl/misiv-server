// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package systemd tells systemd how the server is doing.
package systemd

import (
	"net"
	"os"
)

// Ready says that the server works. Until then "systemctl start" waits, so it can tell when the
// server stopped instead. It does nothing for a server that systemd did not start.
func Ready() error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	conn, err := net.Dial("unixgram", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}
