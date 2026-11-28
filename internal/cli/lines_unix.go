// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package cli

import (
	"errors"
	"io"
	"strings"

	"golang.org/x/sys/unix"
)

// readLines switches the terminal's line mode off while it reads, and edits
// the lines itself with a lineEditor, so that long pasted lines arrive whole.
// The terminal is put back as it was afterwards. If its settings can't be
// changed, the lines are read in line mode instead.
func (t tty) readLines(more func(line string) bool) error {
	fd := int(t.f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return eachLine(t.readLine, more)
	}
	raw := *old
	// No line mode and no echo: the lineEditor shows what is typed. Ctrl-C,
	// Ctrl-Z and the other special keys arrive as ordinary keys, so openxor,
	// not the terminal, decides what they do, and always puts it back.
	raw.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG | unix.IEXTEN
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &raw); err != nil {
		return eachLine(t.readLine, more)
	}
	defer unix.IoctlSetTermios(fd, ioctlSetTermios, old)

	var echo io.Writer = t.f
	if old.Lflag&unix.ECHO == 0 {
		echo = io.Discard
	}
	e := newLineEditor(echo, old.Cc[unix.VERASE], old.Cc[unix.VKILL], old.Cc[unix.VWERASE], old.Cc[unix.VEOF], old.Cc[unix.VINTR])
	return e.run(t.f, more)
}

// readToEnd reads lines until the input ends (Ctrl-D) and joins them with
// line breaks.
func (t tty) readToEnd() ([]byte, error) {
	var lines []string
	err := t.readLines(func(line string) bool {
		lines = append(lines, line)
		return true
	})
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return []byte(strings.Join(lines, "\n")), nil
}
