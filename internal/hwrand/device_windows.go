// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DCB flags (the bit fields of the Windows DCB structure).
const (
	dcbBinary        = 1 << 0
	dtrControlEnable = 1 << 4
	rtsControlEnable = 1 << 12
)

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
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	d := &device{}
	var dcb windows.DCB
	dcb.DCBlength = uint32(unsafe.Sizeof(dcb))
	if windows.GetCommState(h, &dcb) == nil {
		dcb.BaudRate = 115200
		dcb.Flags = dcbBinary | dtrControlEnable | rtsControlEnable
		dcb.ByteSize = 8
		dcb.Parity = 0   // NOPARITY
		dcb.StopBits = 0 // ONESTOPBIT
		if err := windows.SetCommState(h, &dcb); err != nil {
			windows.CloseHandle(h)
			return nil, &os.PathError{Op: "set up serial port", Path: path, Err: err}
		}
		if err := windows.SetCommTimeouts(h, &windows.CommTimeouts{ReadTotalTimeoutConstant: 1000}); err != nil {
			windows.CloseHandle(h)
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
