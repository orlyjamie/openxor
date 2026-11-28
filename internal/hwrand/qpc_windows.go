// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"syscall"
	"unsafe"
)

// Go's monotonic clock on Windows reads the system's interrupt time, which
// moves only at each timer interrupt, every 0.5 to 15.6 ms: far too coarse to
// see timing jitter. QueryPerformanceCounter is the finest clock Windows
// offers programs, typically 10 MHz (100 ns).
//
// openxor calls Windows through the standard library's syscall package, not
// golang.org/x/sys/windows, which brings in Go's networking code.
// kernel32.dll is one of Windows' known DLLs, so this always loads the copy
// in the Windows system folder, never a file of the same name elsewhere.
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	qpc      = kernel32.NewProc("QueryPerformanceCounter").Addr()
	qpcHz    = qpcFrequency()
)

func qpcFrequency() float64 {
	var f int64
	syscall.SyscallN(kernel32.NewProc("QueryPerformanceFrequency").Addr(), uintptr(unsafe.Pointer(&f)))
	if f <= 0 {
		return 1e7
	}
	return float64(f)
}

// qpcNow reads QueryPerformanceCounter, in units of 1/qpcHz seconds.
func qpcNow() int64 {
	var t int64
	syscall.SyscallN(qpc, uintptr(unsafe.Pointer(&t)))
	return t
}
