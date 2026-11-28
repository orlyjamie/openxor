// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// memoryStatusEx is the Windows API's MEMORYSTATUSEX structure.
type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

var globalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

// memory reports how much memory is free for programs to use and how much the
// computer has, in bytes, from GlobalMemoryStatusEx. A figure it can't find is 0.
func memory() (free, total uint64) {
	if globalMemoryStatusEx.Find() != nil {
		return 0, 0
	}
	var m memoryStatusEx
	m.length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); ok == 0 {
		return 0, 0
	}
	return m.availPhys, m.totalPhys
}
