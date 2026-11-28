// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLogoArt(t *testing.T) {
	// The approved art, byte for byte.
	sum := sha256.Sum256([]byte(logo))
	if got := hex.EncodeToString(sum[:]); got != "954f864dd5726253c8ff98f260fad23704b0ee5f8019f83d2631ba055e3233f6" {
		t.Errorf("logo.txt has changed: sha256 %s", got)
	}
	lines := strings.Split(strings.TrimSuffix(logo, "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("the logo has %d lines, want 6", len(lines))
	}
	for i, line := range lines {
		if n := utf8.RuneCountInString(line); n != 56 {
			t.Errorf("logo line %d is %d columns wide, want 56", i+1, n)
		}
	}
}

func TestLogoAllowed(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	cases := []struct {
		name     string
		terminal bool
		noColor  string
		term     string
		modern   func() bool
		want     bool
	}{
		{"terminal", true, "", "xterm-256color", yes, true},
		{"terminal without TERM, as on Windows", true, "", "", yes, true},
		{"output to a file or another program", false, "", "xterm-256color", yes, false},
		{"NO_COLOR set", true, "1", "xterm-256color", yes, false},
		{"TERM=dumb", true, "", "dumb", yes, false},
		{"legacy Windows console", true, "", "", no, false},
	}
	for _, c := range cases {
		if got := logoAllowed(c.terminal, c.noColor, c.term, c.modern); got != c.want {
			t.Errorf("%s: logoAllowed = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVersionPlain(t *testing.T) {
	// Output that isn't a terminal, as in CI's smoke test, gets the plain line only.
	for _, arg := range []string{"version", "-version", "--version"} {
		out, _, code := run(t, "", arg)
		if code != 0 || out != versionLine()+"\n" {
			t.Errorf("%s: code %d, %q", arg, code, out)
		}
	}
	if !strings.HasPrefix(versionLine(), "openxor "+Version+" (") {
		t.Errorf("version line: %q", versionLine())
	}
}
