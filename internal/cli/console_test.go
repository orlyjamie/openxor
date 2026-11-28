// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// edit types keys into a lineEditor with the usual terminal keys, and
// returns the lines it finished, what it showed, and its error.
func edit(keys string) ([]string, string, error) {
	var shown bytes.Buffer
	e := newLineEditor(&shown, 0x7f, 0x15, 0x17, 0x04, 0x03)
	var lines []string
	err := e.run(strings.NewReader(keys), func(line string) bool {
		lines = append(lines, line)
		return true
	})
	return lines, shown.String(), err
}

func TestLineEditor(t *testing.T) {
	// Far longer than a terminal's line mode holds: 1024 characters on macOS, 4096 on Linux.
	long := "oxr:" + strings.Repeat("Ab0-_", 4000)
	cases := []struct {
		name  string
		keys  string
		lines []string
		err   error
	}{
		{"lines", "one\ntwo\n", []string{"one", "two"}, io.EOF},
		{"a long pasted line", long + "\n", []string{long}, io.EOF},
		{"Backspace", "hellp\x7fo\n", []string{"hello"}, io.EOF},
		{"Ctrl-H", "hellp\bo\n", []string{"hello"}, io.EOF},
		{"Backspace on an empty line", "\x7fx\n", []string{"x"}, io.EOF},
		{"Backspace over letters of two bytes", "über\x7f\x7f\x7f\x7fover\n", []string{"over"}, io.EOF},
		{"Ctrl-U", "wrong\x15right\n", []string{"right"}, io.EOF},
		{"Ctrl-W", "one two  \x17three\n", []string{"one three"}, io.EOF},
		{"arrow keys", "le\x1b[Dft\x1bOA\n", []string{"left"}, io.EOF},
		{"carriage returns", "a\r\nb\rc\n", []string{"a", "b", "c"}, io.EOF},
		{"tab and bell", "tab\there\a\n", []string{"tab\there"}, io.EOF},
		{"Ctrl-D after a line", "one\ntwo\x04", []string{"one", "two"}, io.EOF},
		{"Ctrl-D on an empty line", "\x04", nil, io.EOF},
		{"Ctrl-C", "one\ntwo\x03", []string{"one"}, errQuit},
		{"no Enter before the end", "one", []string{"one"}, io.EOF},
	}
	for _, c := range cases {
		lines, _, err := edit(c.keys)
		if !slices.Equal(lines, c.lines) || !errors.Is(err, c.err) {
			t.Errorf("%s: got %q, %v; want %q, %v", c.name, lines, err, c.lines, c.err)
		}
	}

	if _, shown, _ := edit("hellp\x7fo\x1b[D\n"); shown != "hellp\b \bo\r\n" {
		t.Errorf("shown on the screen: %q", shown)
	}
	if _, shown, _ := edit("one\x04"); shown != "one\r\n" {
		t.Errorf("Ctrl-D after text should end the line on the screen: %q", shown)
	}
}

func TestLineEditorStops(t *testing.T) {
	// When more returns false, nothing after that line is read: it is left
	// for the next question.
	r := strings.NewReader("first\nsecond\n")
	e := newLineEditor(io.Discard, 0x7f, 0x15, 0x17, 0x04, 0x03)
	var lines []string
	err := e.run(r, func(line string) bool {
		lines = append(lines, line)
		return false
	})
	if err != nil || !slices.Equal(lines, []string{"first"}) || r.Len() != len("second\n") {
		t.Errorf("got %q, %v, with %d bytes left unread", lines, err, r.Len())
	}

	// Ctrl-D stops reading too.
	r = strings.NewReader("one\x04two\n")
	lines = nil
	err = e.run(r, func(line string) bool {
		lines = append(lines, line)
		return true
	})
	if !errors.Is(err, io.EOF) || !slices.Equal(lines, []string{"one"}) || r.Len() != len("two\n") {
		t.Errorf("Ctrl-D: got %q, %v, with %d bytes left unread", lines, err, r.Len())
	}

	// A key the terminal has switched off, 0 or 0xff, does nothing.
	e = newLineEditor(io.Discard, 0x7f, 0, 0xff, 0x04, 0x03)
	lines = nil
	err = e.run(strings.NewReader("a\x00b\n"), func(line string) bool {
		lines = append(lines, line)
		return true
	})
	if !errors.Is(err, io.EOF) || !slices.Equal(lines, []string{"ab"}) {
		t.Errorf("switched-off keys: got %q, %v", lines, err)
	}
}
