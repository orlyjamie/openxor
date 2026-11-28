// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testWords = "correct horse battery"

// fixedWords makes the emergency wipe ask for testWords instead of random ones.
func fixedWords(t *testing.T) {
	t.Helper()
	old := wipeWords
	wipeWords = func() (string, error) { return testWords, nil }
	t.Cleanup(func() { wipeWords = old })
}

func TestWipe(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	s := newScript(testWords)
	_, errOut, code := runScript(t, s, "forget", "--no-preserve", "--vault", jamie)
	if code != 0 {
		t.Fatalf("wipe: code %d\n%s", code, errOut)
	}
	for _, want := range []string{
		"Emergency wipe of the vault jamie.oxv",
		"type these three words",
		"press any key to cancel",
		"Wiping in 3… 2… 1…",
		"✓ Wiped jamie.oxv",
		"A copy of this vault made before the wipe",
		"Flash memory",
		"run openxor forget with\nyour name",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the wipe should say %q:\n%s", want, errOut)
		}
	}
	if s.ticks != 3 || s.restored != 1 {
		t.Errorf("countdown: %d ticks, terminal restored %d times; want 3 and 1", s.ticks, s.restored)
	}
	if opens(jamie, jamiePW) {
		t.Fatal("the vault still opens after the wipe")
	}
	if _, errOut, code := run(t, "", "status", "--vault", jamie, "--password-file", filepath.Join(dir, "jamie.pw")); code != 1 || !strings.Contains(errOut, "has been wiped") {
		t.Errorf("status after the wipe: code %d\n%s", code, errOut)
	}
	if !opens(filepath.Join(dir, "sam.oxv"), samPW) {
		t.Error("wiping Jamie's vault changed Sam's")
	}
}

func TestWipeWrongWords(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	for _, typed := range []string{"correct horse stapler", "Correct Horse Battery", "correct horse", ""} {
		s := newScript(typed)
		_, errOut, code := runScript(t, s, "forget", "--no-preserve", "--vault", jamie)
		if code != 1 || !strings.Contains(errOut, "nothing was deleted") {
			t.Errorf("typed %q: code %d\n%s", typed, code, errOut)
		}
		if s.ticks != 0 {
			t.Errorf("typed %q: the countdown started", typed)
		}
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("the vault was wiped without the right words")
	}
	// Extra spaces around and between the words are fine.
	s := newScript("  correct  horse battery ")
	if _, errOut, code := runScript(t, s, "forget", "--no-preserve", "--practice", "--vault", jamie); code != 0 {
		t.Errorf("words with extra spaces: code %d\n%s", code, errOut)
	}
}

func TestWipeCancel(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	for second := 1; second <= 3; second++ {
		s := newScript(testWords)
		s.keyAt = second
		_, errOut, code := runScript(t, s, "forget", "--no-preserve", "--vault", jamie)
		if code != 1 || !strings.Contains(errOut, "cancelled, so nothing was deleted") {
			t.Errorf("key in second %d: code %d\n%s", second, code, errOut)
		}
		if s.restored != 1 {
			t.Errorf("key in second %d: terminal restored %d times, want 1", second, s.restored)
		}
		if strings.Contains(errOut, "Wiped") {
			t.Errorf("key in second %d: says it wiped:\n%s", second, errOut)
		}
	}
	s := newScript(testWords)
	s.keyAt = 2
	_, errOut, _ := runScript(t, s, "forget", "--no-preserve", "--vault", jamie)
	if !strings.Contains(errOut, "Wiping in 3… 2…") || strings.Contains(errOut, "1…") {
		t.Errorf("the countdown should stop at the key press:\n%s", errOut)
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("the vault was wiped although the countdown was cancelled")
	}
}

func TestWipePractice(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	s := newScript(testWords)
	_, errOut, code := runScript(t, s, "forget", "--no-preserve", "--practice", "--vault", jamie)
	if code != 0 {
		t.Fatalf("practice: code %d\n%s", code, errOut)
	}
	if !strings.HasPrefix(errOut, "PRACTICE RUN") || !strings.Contains(errOut, "nothing will be deleted") {
		t.Errorf("practice should say at the start that nothing will be deleted:\n%s", errOut)
	}
	if !strings.Contains(errOut, "PRACTICE FINISHED: nothing was deleted") || strings.Contains(errOut, "✓ Wiped") {
		t.Errorf("practice should say at the end that nothing was deleted:\n%s", errOut)
	}
	if s.ticks != 3 || s.restored != 1 || !strings.Contains(errOut, "Wiping in 3… 2… 1…") {
		t.Errorf("practice should run the whole countdown: %d ticks, restored %d times\n%s", s.ticks, s.restored, errOut)
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("practice wiped the vault")
	}
}

func TestWipePicksVault(t *testing.T) {
	dir := setUpPair(t)
	t.Chdir(dir)
	fixedWords(t)
	// No --vault, and two vaults in the folder: pick the second, sam.oxv.
	_, errOut, code := runScript(t, newScript("2", testWords), "forget", "--no-preserve")
	if code != 0 || !strings.Contains(errOut, "Which one do you want to wipe?") || !strings.Contains(errOut, "vault sam.oxv") {
		t.Fatalf("wipe: code %d\n%s", code, errOut)
	}
	if opens("sam.oxv", samPW) || !opens("jamie.oxv", jamiePW) {
		t.Fatal("the wrong vault was wiped")
	}
}

func TestWipeRefusals(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	pw := filepath.Join(dir, "jamie.pw")
	fixedWords(t)

	// Without a terminal, even with the right words waiting on the input.
	if _, errOut, code := run(t, testWords+"\n", "forget", "--no-preserve", "--vault", jamie); code != 2 || !strings.Contains(errOut, "only runs at a terminal") {
		t.Errorf("no terminal: code %d\n%s", code, errOut)
	}
	for _, args := range [][]string{
		{"forget", "--practice", "--vault", jamie, "sam"},
		{"forget", "--no-preserve", "--yes", "--vault", jamie},
		{"forget", "--no-preserve", "--vault", jamie, "sam"},
		{"forget", "--no-preserve", "--password-file", pw, "--vault", jamie},
		{"forget", "--no-preserv", "--vault", jamie},
		{"forget", "--no-preserve", "--vault", filepath.Join(dir, "jamie.pw")},
	} {
		s := newScript(testWords)
		if _, errOut, code := runScript(t, s, args...); code == 0 || s.ticks != 0 {
			t.Errorf("%v: code %d, %d countdown ticks\n%s", args, code, s.ticks, errOut)
		}
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("a refused wipe changed the vault")
	}
}

func TestWipeReadOnly(t *testing.T) {
	dir := setUpPair(t)
	jamie := filepath.Join(dir, "jamie.oxv")
	fixedWords(t)
	if err := os.Chmod(jamie, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(jamie, 0o600) })
	if f, err := os.OpenFile(jamie, os.O_RDWR, 0); err == nil {
		f.Close()
		t.Skip("this user can write to read-only files")
	}
	// A vault that can't be written to is refused before the words and the
	// countdown, in a practice run too, so practising shows the problem.
	for _, args := range [][]string{
		{"forget", "--no-preserve", "--practice", "--vault", jamie},
		{"forget", "--no-preserve", "--vault", jamie},
	} {
		s := newScript(testWords)
		_, errOut, code := runScript(t, s, args...)
		if code != 1 || !strings.Contains(errOut, "can't write to") || !strings.Contains(errOut, "nothing was deleted") || strings.Contains(errOut, "type these three words") || s.ticks != 0 {
			t.Errorf("%v: code %d, %d countdown ticks\n%s", args, code, s.ticks, errOut)
		}
	}
	if err := os.Chmod(jamie, 0o600); err != nil {
		t.Fatal(err)
	}
	if !opens(jamie, jamiePW) {
		t.Fatal("a refused wipe changed the vault")
	}
}
