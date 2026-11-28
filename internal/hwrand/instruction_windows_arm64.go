// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"syscall"
)

// processors is where Windows records each processor core's ID registers.
// The value "CP 4030" is ID_AA64ISAR0_EL1 (op0 3, op1 0, CRn 0, CRm 6, op2 0);
// its bits 60 to 63 are 1 or more when the core has FEAT_RNG, and so RNDR and
// RNDRRS, which programs may then read.
const processors = `HARDWARE\DESCRIPTION\System\CentralProcessor`

var haveInstruction = sync.OnceValues(func() (bool, string) {
	const unknown = "Windows didn't say whether this Arm processor has RNDRRS"
	k, err := openKey(syscall.HKEY_LOCAL_MACHINE, processors, syscall.KEY_ENUMERATE_SUB_KEYS)
	if err != nil {
		return false, unknown
	}
	defer syscall.RegCloseKey(k)
	cores, err := subKeys(k)
	if err != nil || len(cores) == 0 {
		return false, unknown
	}
	// Every core must have it, since openxor may run on any of them.
	for _, core := range cores {
		c, err := openKey(k, core, syscall.KEY_QUERY_VALUE)
		if err != nil {
			return false, unknown
		}
		isar0, err := integerValue(c, "CP 4030")
		syscall.RegCloseKey(c)
		if err != nil {
			return false, unknown
		}
		if isar0>>60 == 0 {
			return false, "this Arm processor has no RNDRRS instruction"
		}
	}
	return true, ""
})

// The registry is read through the standard library's syscall package, not
// golang.org/x/sys/windows/registry, which brings in Go's networking code.

// errNoMoreItems is ERROR_NO_MORE_ITEMS, which ends a list of subkeys.
const errNoMoreItems = syscall.Errno(259)

// openKey opens the registry key path under parent.
func openKey(parent syscall.Handle, path string, access uint32) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var k syscall.Handle
	if err := syscall.RegOpenKeyEx(parent, p, 0, access, &k); err != nil {
		return 0, err
	}
	return k, nil
}

// subKeys lists the names of the registry key k's subkeys.
func subKeys(k syscall.Handle) ([]string, error) {
	// Windows needs every call of one listing on the same thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var names []string
	buf := make([]uint16, 256) // a key's name is at most 255 characters
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil)
		if err == errNoMoreItems {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		names = append(names, syscall.UTF16ToString(buf[:n]))
	}
}

// integerValue reads the registry value name of the key k, which must be a
// 32-bit or 64-bit number.
func integerValue(k syscall.Handle, name string) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var typ uint32
	var buf [8]byte
	n := uint32(len(buf))
	if err := syscall.RegQueryValueEx(k, p, nil, &typ, &buf[0], &n); err != nil {
		return 0, err
	}
	switch {
	case typ == syscall.REG_QWORD && n == 8:
		return binary.LittleEndian.Uint64(buf[:]), nil
	case typ == syscall.REG_DWORD && n == 4:
		return uint64(binary.LittleEndian.Uint32(buf[:4])), nil
	}
	return 0, errors.New("the registry value isn't a number")
}
