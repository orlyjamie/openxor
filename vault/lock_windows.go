// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"os"
	"syscall"
	"unsafe"
)

// kernel32.dll is one of Windows' known DLLs, so this always loads the copy
// in the Windows system folder, never a file of the same name elsewhere.
var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2

	errorLockViolation = syscall.Errno(33) // ERROR_LOCK_VIOLATION
)

// lockOffsetHigh places the lock at byte 2^62 of the file (offset 0, high
// part 2^30), far past the end of any vault. Windows locks are mandatory:
// other programs can't read or write the bytes a lock covers. Locking a byte
// that no vault ever has keeps the file readable for Inspect and writable for
// the emergency wipe, while a second openxor still can't take the same lock.
const lockOffsetHigh = 1 << 30

// lockFile locks f with LockFileEx, without waiting: exclusively while a vault
// is open, or shared, only to check, for Inspect. It returns ErrInUse if
// another open vault holds the lock. A file system that can't lock files gets
// no lock, so the vault still opens as it did before openxor had locks.
func lockFile(f *os.File, exclusive bool) error {
	if procLockFileEx.Find() != nil {
		return nil
	}
	flags := uintptr(lockfileFailImmediately)
	if exclusive {
		flags |= lockfileExclusiveLock
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return nil
	}
	ol := new(syscall.Overlapped)
	ol.OffsetHigh = lockOffsetHigh
	var ok uintptr
	var lerr error
	err = rc.Control(func(h uintptr) {
		ok, _, lerr = procLockFileEx.Call(h, flags, 0, 1, 0, uintptr(unsafe.Pointer(ol)))
	})
	if err == nil && ok == 0 && lerr == errorLockViolation {
		return ErrInUse
	}
	return nil
}

// unlockFile releases the lock lockFile took, if it took one. Windows also
// releases it when the file is closed, but not always straight away, so a
// vault closed and opened again at once could find itself still locked.
func unlockFile(f *os.File) {
	if procUnlockFileEx.Find() != nil {
		return
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	ol := new(syscall.Overlapped)
	ol.OffsetHigh = lockOffsetHigh
	rc.Control(func(h uintptr) {
		procUnlockFileEx.Call(h, 0, 1, 0, uintptr(unsafe.Pointer(ol)))
	})
}
