// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// console is the terminal a person is typing at. Everything openxor asks
// interactively goes through it, so tests can replace it with a script.
type console interface {
	// readLine reads one typed line, without its line ending.
	readLine() (string, error)

	// readLines reads typed or pasted lines and passes each one, without its
	// line ending, to more, until more returns false or the input ends. At
	// the end of the input (Ctrl-D) it passes on any line not yet finished
	// with Enter, then returns io.EOF. Long lines arrive whole: see
	// lineEditor.
	readLines(more func(line string) bool) error

	// readHidden reads one typed line without showing it on the screen.
	readHidden() ([]byte, error)

	// keys switches the terminal so that a single key press is noticed
	// without Enter, and signals each press on pressed. restore switches the
	// terminal back, and must always be called.
	keys() (pressed <-chan struct{}, restore func(), err error)

	// after returns a channel that receives once d has passed.
	after(d time.Duration) <-chan time.Time
}

// consoleFor returns the console a person types at through stdin, or nil if
// stdin isn't a terminal: a file, a pipe or another program.
func consoleFor(stdin io.Reader) console {
	if c, ok := stdin.(console); ok {
		return c
	}
	if f := terminal(stdin); f != nil {
		return tty{f}
	}
	return nil
}

// tty is a real terminal.
type tty struct{ f *os.File }

func (t tty) readLine() (string, error) {
	// One byte at a time, so nothing typed after this line is taken early and
	// lost to the next question, which may read the terminal another way.
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := t.f.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimSuffix(string(line), "\r"), nil
			}
			line = append(line, b[0])
			continue
		}
		if err == nil {
			err = io.EOF
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		return "", err
	}
}

func (t tty) readHidden() ([]byte, error) {
	return readPassword(t.f)
}

func (t tty) keys() (<-chan struct{}, func(), error) {
	restoreTerminal, err := makeRaw(t.f)
	if err != nil {
		return nil, nil, err
	}
	pressed := make(chan struct{}, 1)
	press := func() {
		select {
		case pressed <- struct{}{}:
		default:
		}
	}
	go func() {
		// If no key is pressed, this read is still waiting after the terminal
		// is restored. That is harmless: openxor exits straight afterwards.
		b := make([]byte, 1)
		t.f.Read(b)
		press()
	}()
	// In raw mode Ctrl-C arrives as an ordinary key. Closing the window or
	// stopping openxor from elsewhere sends a signal instead, which cancels
	// too, so the terminal is still restored.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			press()
		case <-done:
		}
	}()
	var once sync.Once
	restore := func() {
		once.Do(func() {
			signal.Stop(sig)
			close(done)
			restoreTerminal()
		})
	}
	return pressed, restore, nil
}

func (t tty) after(d time.Duration) <-chan time.Time {
	return time.After(d)
}

// eachLine passes the lines readLine returns to more, as readLines does.
func eachLine(readLine func() (string, error), more func(line string) bool) error {
	for {
		line, err := readLine()
		if err != nil {
			return err
		}
		if !more(line) {
			return nil
		}
	}
}

// readToEnd reads stdin until it ends. A terminal is read with its line mode
// switched off where openxor knows how, so that a long pasted line arrives
// whole (see lineEditor); there the lines are joined with line breaks.
func readToEnd(stdin io.Reader) ([]byte, error) {
	if t, ok := consoleFor(stdin).(tty); ok {
		return t.readToEnd()
	}
	return io.ReadAll(stdin)
}

// lineEditor edits typed lines itself, for a terminal whose line mode is
// switched off. In line mode the terminal keeps each line until Enter is
// pressed, with room for only about 1024 characters on macOS and 4096 on
// Linux, so a long message pasted as one line would be cut short.
//
// It shows each character typed, and handles the keys that delete the last
// character (Backspace), the last word (Ctrl-W) or the whole line (Ctrl-U).
// Ctrl-D ends the input and Ctrl-C stops openxor. Arrow keys, and other keys
// that send escape sequences, do nothing.
type lineEditor struct {
	echo io.Writer
	line []byte

	// The terminal's own keys for erasing a character, the line and a word,
	// ending the input and stopping; -1 where it has none.
	erase, kill, word, eof, intr int

	// esc is 1 just after Esc and 2 inside an escape sequence.
	esc int

	// cr is set just after a carriage return, so that a line ending of CR
	// and LF counts once.
	cr bool
}

// newLineEditor returns a lineEditor that shows what is typed on echo, using
// the terminal's keys for erasing a character, the line and a word, ending
// the input and stopping. A key that is 0 or 0xff is switched off.
func newLineEditor(echo io.Writer, erase, kill, word, eof, intr byte) *lineEditor {
	key := func(b byte) int {
		if b == 0 || b == 0xff {
			return -1
		}
		return int(b)
	}
	return &lineEditor{echo: echo, erase: key(erase), kill: key(kill), word: key(word), eof: key(eof), intr: key(intr)}
}

// run reads keys from r one byte at a time, so nothing after the last line
// is taken from whatever reads r next, and passes each finished line to
// more, as readLines does.
func (e *lineEditor) run(r io.Reader, more func(line string) bool) error {
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			var done bool
			if done, err = e.press(b[0]); done {
				line := string(e.line)
				e.line = e.line[:0]
				if !more(line) {
					return nil
				}
				continue
			}
		} else if err == nil {
			err = io.EOF
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(e.line) > 0 {
				more(string(e.line))
			}
			return err
		}
	}
}

// press handles one byte typed or pasted. It reports done when Enter
// finishes the line, and returns io.EOF when the input ends or errQuit
// when Ctrl-C stops openxor.
func (e *lineEditor) press(b byte) (done bool, err error) {
	cr := e.cr
	e.cr = false
	switch e.esc {
	case 1:
		e.esc = 0
		if b == '[' || b == 'O' {
			e.esc = 2
		}
		return false, nil
	case 2:
		if b >= 0x40 && b <= 0x7e {
			e.esc = 0
		}
		return false, nil
	}
	switch k := int(b); {
	case b == '\r':
		e.cr = true
		e.show("\r\n")
		return true, nil
	case b == '\n':
		if cr {
			return false, nil
		}
		e.show("\r\n")
		return true, nil
	case k == e.eof:
		if len(e.line) > 0 {
			e.show("\r\n")
		}
		return false, io.EOF
	case k == e.intr:
		e.show("\r\n")
		return false, errQuit
	case k == e.erase || b == 0x7f || b == '\b':
		e.rubout(1)
	case k == e.word:
		// Erase the spaces at the end of the line, then the word before them.
		n, i := 0, len(e.line)
		for _, inWord := range []bool{false, true} {
			for i > 0 {
				r, size := utf8.DecodeLastRune(e.line[:i])
				if unicode.IsSpace(r) == inWord {
					break
				}
				i -= size
				n++
			}
		}
		e.rubout(n)
	case k == e.kill:
		e.rubout(utf8.RuneCount(e.line))
	case b == 0x1b:
		e.esc = 1
	case b < ' ' && b != '\t':
		// Other control keys do nothing.
	default:
		e.line = append(e.line, b)
		e.echo.Write([]byte{b})
	}
	return false, nil
}

// show writes s to the terminal.
func (e *lineEditor) show(s string) {
	io.WriteString(e.echo, s)
}

// rubout erases the last n characters of the line, on the screen too.
func (e *lineEditor) rubout(n int) {
	for ; n > 0 && len(e.line) > 0; n-- {
		_, size := utf8.DecodeLastRune(e.line)
		e.line = e.line[:len(e.line)-size]
		e.show("\b \b")
	}
}

// ask shows prompt and returns the line typed, without surrounding spaces.
func ask(c console, stderr io.Writer, prompt string) (string, error) {
	fmt.Fprint(stderr, prompt)
	line, err := c.readLine()
	if errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr)
		return "", errQuit
	}
	return strings.TrimSpace(line), err
}

// askDefault asks for a value, offering def if Enter is pressed on its own.
func askDefault(c console, stderr io.Writer, prompt, def string) (string, error) {
	if def != "" {
		prompt += " [" + def + "]"
	}
	s, err := ask(c, stderr, prompt+": ")
	if s == "" {
		s = def
	}
	return s, err
}

// choose shows numbered options and returns the index of the one chosen. It
// asks again until it gets a number from the list. q quits.
func choose(c console, stderr io.Writer, title string, options []string) (int, error) {
	fmt.Fprintln(stderr)
	fmt.Fprintln(stderr, title)
	for i, o := range options {
		fmt.Fprintf(stderr, "  %d) %s\n", i+1, o)
	}
	for {
		s, err := ask(c, stderr, "> ")
		if err != nil {
			return 0, err
		}
		if s == "q" || s == "Q" || s == "quit" {
			return 0, errQuit
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		fmt.Fprintf(stderr, "Type a number from 1 to %d, then press Enter.\n", len(options))
	}
}
