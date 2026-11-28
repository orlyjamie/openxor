// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package cli

import "io"

// readLines reads lines in the terminal's line mode, one at a time, as
// readLine does.
func (t tty) readLines(more func(line string) bool) error {
	return eachLine(t.readLine, more)
}

// readToEnd reads the terminal until the input ends: Ctrl-Z then Enter on
// Windows.
func (t tty) readToEnd() ([]byte, error) {
	return io.ReadAll(t.f)
}
