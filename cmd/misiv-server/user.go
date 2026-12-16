// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// becomeOwner goes on as the user who has the messages, when root gives a command. The server runs
// as that user, and cannot use what root makes there. MariaDB also knows who is there by the user
// of the system, when it was told to ask for no password.
func becomeOwner(dataDir string) error {
	owner, ok, err := otherOwner(dataDir)
	if err != nil || !ok {
		return err
	}
	if err := syscall.Setgroups([]int{int(owner.Gid)}); err != nil {
		return err
	}
	if err := syscall.Setgid(int(owner.Gid)); err != nil {
		return err
	}
	return syscall.Setuid(int(owner.Uid))
}

// refuseRoot is for the server itself: root has to start it as the right user.
func refuseRoot(dataDir string) error {
	_, ok, err := otherOwner(dataDir)
	if ok {
		err = fmt.Errorf("%s is not of root, so the server must not run as root: start it with systemctl start misiv-server", dataDir)
	}
	return err
}

// otherOwner gives the owner of the messages, if this is root and the owner is somebody else.
func otherOwner(dataDir string) (owner *syscall.Stat_t, ok bool, err error) {
	if os.Geteuid() != 0 {
		return nil, false, nil
	}
	info, err := os.Stat(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	owner, ok = info.Sys().(*syscall.Stat_t)
	return owner, ok && owner.Uid != 0, nil
}
