// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// The serial port calls the syscall package lacks, from kernel32.dll (see
// qpc_windows.go).
var (
	procGetCommState    = kernel32.NewProc("GetCommState")
	procSetCommState    = kernel32.NewProc("SetCommState")
	procSetCommTimeouts = kernel32.NewProc("SetCommTimeouts")
)

// dcb is the Windows DCB structure, which sets up a serial port:
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-dcb
type dcb struct {
	DCBlength  uint32
	BaudRate   uint32
	Flags      uint32
	wReserved  uint16
	XonLim     uint16
	XoffLim    uint16
	ByteSize   uint8
	Parity     uint8
	StopBits   uint8
	XonChar    byte
	XoffChar   byte
	ErrorChar  byte
	EofChar    byte
	EvtChar    byte
	wReserved1 uint16
}

// commTimeouts is the Windows COMMTIMEOUTS structure:
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-commtimeouts
type commTimeouts struct {
	ReadIntervalTimeout         uint32
	ReadTotalTimeoutMultiplier  uint32
	ReadTotalTimeoutConstant    uint32
	WriteTotalTimeoutMultiplier uint32
	WriteTotalTimeoutConstant   uint32
}

// DCB flags (the bit fields of the Windows DCB structure).
const (
	dcbBinary        = 1 << 0
	dtrControlEnable = 1 << 4
	rtsControlEnable = 1 << 12
)

// commCall calls the serial port function p on the port h with the
// structure at arg, and returns the error Windows reports if it fails.
func commCall(p *syscall.LazyProc, h syscall.Handle, arg unsafe.Pointer) error {
	if err := p.Find(); err != nil {
		return err
	}
	r, _, err := p.Call(uintptr(h), uintptr(arg))
	if r != 0 {
		return nil
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 0 {
		return syscall.EINVAL
	}
	return err
}

// openDevice opens path for reading. COM1 to COM256 are opened as \\.\COMn,
// which Windows needs from COM10 up. A serial port is set to 8-bit bytes with
// no parity and no flow control, with DTR and RTS on (some generators only
// send while they are), and reads that wait at most a second, then return
// what has come. Windows doesn't close a port while a read is waiting on it,
// so a read that waited for bytes that never come would leave openxor stuck
// for good, instead of saying that the generator sent nothing. A serial port
// must be opened for exclusive use.
func openDevice(path string) (collector, error) {
	name := path
	if isCOM(path) {
		name = `\\.\` + path
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	d := &device{}
	var state dcb
	state.DCBlength = uint32(unsafe.Sizeof(state))
	if commCall(procGetCommState, h, unsafe.Pointer(&state)) == nil {
		state.BaudRate = 115200
		state.Flags = dcbBinary | dtrControlEnable | rtsControlEnable
		state.ByteSize = 8
		state.Parity = 0   // NOPARITY
		state.StopBits = 0 // ONESTOPBIT
		if err := commCall(procSetCommState, h, unsafe.Pointer(&state)); err != nil {
			syscall.CloseHandle(h)
			return nil, &os.PathError{Op: "set up serial port", Path: path, Err: err}
		}
		timeouts := commTimeouts{ReadTotalTimeoutConstant: 1000}
		if err := commCall(procSetCommTimeouts, h, unsafe.Pointer(&timeouts)); err != nil {
			syscall.CloseHandle(h)
			return nil, &os.PathError{Op: "set up serial port", Path: path, Err: err}
		}
		d.waits = true
	}
	d.f = os.NewFile(uintptr(h), path)
	return d, nil
}

// isCOM reports whether path names a serial port, such as COM3.
func isCOM(path string) bool {
	rest, ok := strings.CutPrefix(strings.ToUpper(path), "COM")
	n, err := strconv.Atoi(rest)
	return ok && err == nil && n >= 1 && n <= 256
}
