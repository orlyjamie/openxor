// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"os"

	"golang.org/x/term"
)

// isTerminal reports whether f is a terminal.
func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// readPassword reads one line typed at the terminal f without showing it.
func readPassword(f *os.File) ([]byte, error) { return term.ReadPassword(int(f.Fd())) }

// makeRaw switches the terminal f so that each key press can be read on its
// own, without Enter, and returns a function that switches it back.
func makeRaw(f *os.File) (restore func() error, err error) {
	fd := int(f.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	return func() error { return term.Restore(fd, old) }, nil
}
