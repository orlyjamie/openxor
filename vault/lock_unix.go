// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package vault

import (
	"errors"
	"os"
	"syscall"
)

// lockFile locks f with flock, without waiting: exclusively while a vault is
// open, or shared, only to check, for Inspect. It returns ErrInUse if another
// open vault holds the lock. A file system that can't lock files, which some
// network drives can't, gets no lock, so the vault still opens as it did
// before openxor had locks.
func lockFile(f *os.File, exclusive bool) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return nil
	}
	var lerr error
	err = rc.Control(func(fd uintptr) {
		for {
			lerr = syscall.Flock(int(fd), how|syscall.LOCK_NB)
			if lerr != syscall.EINTR {
				return
			}
		}
	})
	if err == nil && errors.Is(lerr, syscall.EWOULDBLOCK) {
		return ErrInUse
	}
	return nil
}

// unlockFile releases the lock lockFile took, if it took one.
func unlockFile(f *os.File) {
	if rc, err := f.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) { syscall.Flock(int(fd), syscall.LOCK_UN) })
	}
}
