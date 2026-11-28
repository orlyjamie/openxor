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

	"golang.org/x/term"
)

// console is the terminal a person is typing at. Everything openxor asks
// interactively goes through it, so tests can replace it with a script.
type console interface {
	// readLine reads one typed line, without its line ending.
	readLine() (string, error)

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
	return term.ReadPassword(int(t.f.Fd()))
}

func (t tty) keys() (<-chan struct{}, func(), error) {
	fd := int(t.f.Fd())
	old, err := term.MakeRaw(fd)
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
			term.Restore(fd, old)
		})
	}
	return pressed, restore, nil
}

func (t tty) after(d time.Duration) <-chan time.Time {
	return time.After(d)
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
