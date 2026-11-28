// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hwrand

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// openDevice opens path for reading. A serial port, which Unix systems treat
// as a terminal, is switched to raw mode, as cfmakeraw does: 8-bit bytes,
// no echo, no line editing, no flow control characters, no translation of
// carriage returns, and no signals from control characters. Its settings are
// put back when it is closed.
func openDevice(path string) (collector, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	d := &device{f: f}
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	var state *term.State
	var rawErr error
	if err := rc.Control(func(fd uintptr) {
		if term.IsTerminal(int(fd)) {
			state, rawErr = term.MakeRaw(int(fd))
		}
	}); err != nil {
		f.Close()
		return nil, err
	}
	if rawErr != nil {
		f.Close()
		return nil, fmt.Errorf("couldn't switch the serial port %s to raw bytes: %w", path, rawErr)
	}
	if state != nil {
		d.restore = func() {
			rc.Control(func(fd uintptr) { term.Restore(int(fd), state) })
		}
	}
	return d, nil
}
