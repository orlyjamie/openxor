// SPDX-License-Identifier: Apache-2.0

package cli

import "os"

// modernConsole reports whether f is a Windows console that accepts virtual
// terminal processing, as consoles do from Windows 10 on. An older, legacy
// console often lacks the block characters the logo is drawn with, so openxor
// prints plain text there instead. The console's settings are left as they were.
func modernConsole(f *os.File) bool {
	mode, err := consoleMode(f)
	if err != nil {
		return false
	}
	if mode&enableVirtualTerminalProcessing != 0 {
		return true
	}
	if setConsoleMode(f, mode|enableVirtualTerminalProcessing) != nil {
		return false
	}
	setConsoleMode(f, mode)
	return true
}
