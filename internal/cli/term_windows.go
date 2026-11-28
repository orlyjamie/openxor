// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"io"
	"os"
	"syscall"
	"unicode/utf8"
)

// openxor uses the Windows console through the standard library's syscall
// package, and kernel32.dll for SetConsoleMode, which syscall lacks, instead
// of golang.org/x/sys/windows and golang.org/x/term, which bring in Go's
// networking code. kernel32.dll is one of Windows' known DLLs, so this always
// loads the copy in the Windows system folder, never a file of the same name
// elsewhere.
var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

// Console modes: https://learn.microsoft.com/windows/console/setconsolemode
const (
	enableProcessedInput            = 0x0001
	enableLineInput                 = 0x0002
	enableEchoInput                 = 0x0004
	enableVirtualTerminalInput      = 0x0200
	enableVirtualTerminalProcessing = 0x0004 // for output
)

func consoleMode(f *os.File) (uint32, error) {
	var mode uint32
	err := syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode)
	return mode, err
}

func setConsoleMode(f *os.File, mode uint32) error {
	if err := procSetConsoleMode.Find(); err != nil {
		return err
	}
	if ok, _, err := procSetConsoleMode.Call(f.Fd(), uintptr(mode)); ok == 0 {
		return err
	}
	return nil
}

// isTerminal reports whether f is a console.
func isTerminal(f *os.File) bool {
	_, err := consoleMode(f)
	return err == nil
}

// readPassword reads one line typed at the console f without showing it.
func readPassword(f *os.File) ([]byte, error) {
	old, err := consoleMode(f)
	if err != nil {
		return nil, err
	}
	if err := setConsoleMode(f, old&^(enableEchoInput|enableLineInput)|enableProcessedInput); err != nil {
		return nil, err
	}
	defer setConsoleMode(f, old)
	pw := make([]byte, 0, 256)
	b := make([]byte, 1)
	for {
		n, err := f.Read(b)
		if n == 1 {
			switch b[0] {
			case '\r':
				return pw, nil
			case '\n':
			case '\b':
				// Backspace removes the last character, whatever its length in bytes.
				_, size := utf8.DecodeLastRune(pw)
				pw = pw[:len(pw)-size]
			default:
				pw = append(pw, b[0])
			}
			continue
		}
		if err == nil {
			err = io.EOF
		}
		if errors.Is(err, io.EOF) && len(pw) > 0 {
			return pw, nil
		}
		clear(pw)
		return nil, err
	}
}

// makeRaw switches the console f so that each key press can be read on its
// own, without Enter, and returns a function that switches it back.
func makeRaw(f *os.File) (restore func() error, err error) {
	old, err := consoleMode(f)
	if err != nil {
		return nil, err
	}
	raw := old &^ (enableEchoInput | enableProcessedInput | enableLineInput)
	// Where the console can, arrow and function keys arrive as key presses
	// too; an older console that can't still gets the rest of raw mode.
	if setConsoleMode(f, raw|enableVirtualTerminalInput) != nil {
		if err := setConsoleMode(f, raw); err != nil {
			return nil, err
		}
	}
	return func() error { return setConsoleMode(f, old) }, nil
}
