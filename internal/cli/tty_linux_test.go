// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// openPTY opens a pseudo-terminal. openxor gets pts, which behaves like a
// real terminal; the test types into it by writing to typist.
func openPTY(t *testing.T) (typist, pts *os.File) {
	t.Helper()
	typist, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	t.Cleanup(func() { typist.Close() })
	if err := unix.IoctlSetPointerInt(int(typist.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(typist.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pts.Close() })
	return typist, pts
}

func typeIn(t *testing.T, typist *os.File, s string) {
	t.Helper()
	if _, err := typist.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// show collects what openxor shows on the terminal, reading it as it comes so
// that the terminal never fills up, and returns a function that waits until
// what it has collected contains want.
func show(typist *os.File) (waitFor func(want string) bool) {
	var mu sync.Mutex
	var shown bytes.Buffer
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := typist.Read(b)
			mu.Lock()
			shown.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return func(want string) bool {
		for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			found := strings.Contains(shown.String(), want)
			mu.Unlock()
			if found {
				return true
			}
		}
		return false
	}
}

// waitLineMode waits until the terminal's line mode is switched on or off.
func waitLineMode(t *testing.T, pts *os.File, on bool) {
	t.Helper()
	for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(10 * time.Millisecond) {
		st, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if (st.Lflag&unix.ICANON != 0) == on {
			return
		}
	}
	t.Fatalf("the terminal's line mode wasn't switched on (%v) in time", on)
}

// finish waits for Run, started in another goroutine, to send its exit code.
func finish(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(60 * time.Second):
		t.Fatal("openxor didn't finish")
	}
	return 0
}

func terminalState(t *testing.T, f *os.File) term.State {
	t.Helper()
	st, err := term.GetState(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return *st
}

func TestRealTerminal(t *testing.T) {
	typist, pts := openPTY(t)
	before := terminalState(t, pts)
	c := consoleFor(pts)
	if c == nil {
		t.Fatal("a pseudo-terminal should count as a terminal")
	}

	// Lines typed ahead are read one at a time, whichever way each is read.
	typeIn(t, typist, "plain words\nhidden words\n")
	if line, err := c.readLine(); err != nil || line != "plain words" {
		t.Fatalf("readLine: %q, %v", line, err)
	}
	if pw, err := c.readHidden(); err != nil || string(pw) != "hidden words" {
		t.Fatalf("readHidden: %q, %v", pw, err)
	}

	// In raw mode a single key press is noticed without Enter.
	pressed, restore, err := c.keys()
	if err != nil {
		t.Fatal(err)
	}
	if terminalState(t, pts) == before {
		t.Error("keys should switch the terminal to raw mode")
	}
	typeIn(t, typist, "x")
	select {
	case <-pressed:
	case <-time.After(10 * time.Second):
		t.Error("a single key press, without Enter, wasn't noticed")
	}
	restore()
	restore()
	if terminalState(t, pts) != before {
		t.Error("the terminal wasn't put back as it was")
	}
}

func TestRealTerminalLogo(t *testing.T) {
	_, pts := openPTY(t)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	if !showLogo(pts) {
		t.Error("the logo should show on a terminal")
	}
	t.Setenv("TERM", "dumb")
	if showLogo(pts) {
		t.Error("the logo shouldn't show with TERM=dumb")
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	if showLogo(pts) {
		t.Error("the logo shouldn't show with NO_COLOR set")
	}
}

func TestRealTerminalMenu(t *testing.T) {
	t.Chdir(setUpPair(t))
	typist, pts := openPTY(t)
	// Everything typed ahead: pick jamie.oxv (1), the password, then quit (5).
	typeIn(t, typist, "1\n"+jamiePW+"\n5\n")
	var out, errOut bytes.Buffer
	if code := Run(nil, pts, &out, &errOut); code != 0 || !strings.Contains(errOut.String(), "Unlocked jamie.oxv") || !strings.Contains(out.String(), "sam: 64.0 KB") {
		t.Fatalf("menu at a real terminal: code %d\n%s\n%s", code, out.String(), errOut.String())
	}
}

func TestRealTerminalWipe(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	args := []string{"forget", "--no-preserve", "--vault", jamie}

	// A key pressed a second into the countdown cancels it.
	typist, pts := openPTY(t)
	before := terminalState(t, pts)
	typeIn(t, typist, testWords+"\n")
	time.AfterFunc(time.Second, func() { typist.WriteString("x") })
	var errOut bytes.Buffer
	if code := Run(args, pts, &bytes.Buffer{}, &errOut); code != 1 || !strings.Contains(errOut.String(), "cancelled, so nothing was deleted") {
		t.Fatalf("cancel: code %d\n%s", code, errOut.String())
	}
	if terminalState(t, pts) != before {
		t.Error("the terminal wasn't put back after a cancelled countdown")
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("a cancelled wipe changed the vault")
	}

	// With no key, the vault is wiped after the full three seconds.
	typist2, pts2 := openPTY(t)
	before = terminalState(t, pts2)
	typeIn(t, typist2, testWords+"\n")
	errOut.Reset()
	start := time.Now()
	if code := Run(args, pts2, &bytes.Buffer{}, &errOut); code != 0 || !strings.Contains(errOut.String(), "Wiping in 3… 2… 1…") {
		t.Fatalf("wipe: code %d\n%s", code, errOut.String())
	}
	if took := time.Since(start); took < 3*time.Second {
		t.Errorf("the countdown took %v, want at least 3s", took)
	}
	if terminalState(t, pts2) != before {
		t.Error("the terminal wasn't put back after the countdown")
	}
	if opens(jamie, jamiePW) {
		t.Fatal("the vault still opens after the wipe")
	}
}

// A message pasted at the terminal as one line is read whole, although it is
// longer than the 4096 characters that Linux keeps of a line in line mode.
func TestRealTerminalLongPaste(t *testing.T) {
	dir := setUpPair(t)
	t.Chdir(dir)
	send := func(text string) string {
		t.Helper()
		out, errOut, code := run(t, text, "send", "--vault", "jamie.oxv", "--to", "sam", "--password-file", "jamie.pw")
		line := strings.TrimSpace(out)
		if code != 0 || len(line) <= 4096 {
			t.Fatalf("send: code %d, a line of %d characters\n%s", code, len(line), errOut)
		}
		return line
	}

	// openxor receive: paste the line, then press Ctrl-D.
	text := strings.Repeat("Come with me if you want to live. ", 150)
	line := send(text)
	typist, pts := openPTY(t)
	shown := show(typist)
	before := terminalState(t, pts)
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run([]string{"receive", "--vault", "sam.oxv", "--password-file", "sam.pw"}, pts, &out, &errOut)
	}()
	waitLineMode(t, pts, false)
	typeIn(t, typist, line+"\n\x04")
	if code := finish(t, done); code != 0 || out.String() != text+"\n" {
		t.Fatalf("receive: code %d\n%s\n%s", code, out.String(), errOut.String())
	}
	if terminalState(t, pts) != before {
		t.Error("the terminal wasn't put back as it was")
	}
	if !shown(line) {
		t.Error("the pasted line wasn't shown on the terminal as it was pasted")
	}

	// The menu: open sam.oxv (2) with its password, read a message (2),
	// paste it and an empty line, then quit (5).
	text = strings.Repeat("I'll be back. ", 400)
	line = send(text)
	typist, pts = openPTY(t)
	show(typist)
	before = terminalState(t, pts)
	out.Reset()
	errOut.Reset()
	go func() { done <- Run(nil, pts, &out, &errOut) }()
	typeIn(t, typist, "2\n"+samPW+"\n2\n")
	waitLineMode(t, pts, false)
	typeIn(t, typist, line+"\n\n")
	waitLineMode(t, pts, true)
	typeIn(t, typist, "5\n")
	if code := finish(t, done); code != 0 || !strings.Contains(out.String(), "\n"+text+"\n") || !strings.Contains(errOut.String(), "From jamie") {
		t.Fatalf("menu: code %d\n%s\n%s", code, out.String(), errOut.String())
	}
	if terminalState(t, pts) != before {
		t.Error("the menu didn't put the terminal back as it was")
	}
}
