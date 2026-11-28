// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// modernConsole reports whether f is a Windows console that accepts virtual
// terminal processing, as consoles do from Windows 10 on. An older, legacy
// console often lacks the block characters the logo is drawn with, so openxor
// prints plain text there instead. The console's settings are left as they were.
func modernConsole(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	if windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return false
	}
	windows.SetConsoleMode(h, mode)
	return true
}
