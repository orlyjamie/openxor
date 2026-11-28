// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"openxor.com/internal/vectors"
)

// flat joins text into one line, so checks don't depend on where it wraps.
func flat(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

func TestSelftest(t *testing.T) {
	out, errOut, code := run(t, "", "selftest")
	if code != 0 {
		t.Fatalf("selftest: code %d\n%s%s", code, out, errOut)
	}
	got := flat(out)
	for _, want := range []string{
		"✓ Known results:", "✓ Messages:", "✓ Vaults:", "✓ Randomness:", "✓ Hardware randomness:", "✓ Unlocking:",
		"7 MAC and 4 message examples", "8.0 MB of this computer's standard randomness",
		"not P = NP-proof", "openxor found 1 source of hardware randomness",
		"- test noise, random bytes standing in for hardware: passed the health tests.",
		"the standard settings", "All 6 checks passed.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("selftest should say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "✗") {
		t.Errorf("selftest shows a failed check:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if n := len([]rune(line)); n > 78 {
			t.Errorf("line is %d characters long: %q", n, line)
		}
	}
}

func TestSelftestHarder(t *testing.T) {
	out, errOut, code := run(t, "", "selftest", "--harder")
	if code != 0 || !strings.Contains(flat(out), "the --harder settings") {
		t.Fatalf("selftest --harder: code %d\n%s%s", code, out, errOut)
	}
	if _, errOut, code := run(t, "", "selftest", "now"); code != 2 || !strings.Contains(errOut, "--harder") {
		t.Fatalf("selftest now: code %d, %s", code, errOut)
	}
}

// stuck is randomness that has broken down: every byte is zero.
type stuck struct{}

func (stuck) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestSelftestFailures(t *testing.T) {
	cases := []struct {
		name  string
		setup func()
		says  string
	}{
		{"broken randomness", func() { systemRandom = stuck{} }, "✗ Randomness: this computer's standard randomness failed a health test"},
		{"slow unlocking", func() { slowUnlock = -time.Nanosecond }, "✗ Unlocking: one unlock with the standard settings"},
		{"not enough free memory", func() { freeMemory = func() (uint64, uint64) { return 1 << 10, 1 << 30 } }, "than this computer has free right now (1.0 KB)"},
		{"not enough memory in all", func() { freeMemory = func() (uint64, uint64) { return 0, 1 << 10 } }, "more than half of all this computer's memory (1.0 KB)"},
		{"no hardware randomness", func() { findHardware = noHardware }, "✗ Hardware randomness: openxor found no hardware randomness here that it can use"},
	}
	for _, c := range cases {
		savedRandom, savedSlow, savedMemory, savedHardware := systemRandom, slowUnlock, freeMemory, findHardware
		c.setup()
		out, errOut, code := run(t, "", "selftest")
		systemRandom, slowUnlock, freeMemory, findHardware = savedRandom, savedSlow, savedMemory, savedHardware
		if code != 1 || !strings.Contains(flat(out), c.says) || !strings.Contains(errOut, "1 of 6 checks failed") {
			t.Errorf("%s: code %d, want 1; the output should say %q\n%s%s", c.name, code, c.says, out, errOut)
		}
		if strings.Contains(out, "All 6 checks passed") {
			t.Errorf("%s: selftest says everything passed:\n%s", c.name, out)
		}
	}
}

// TestGenerateStopsOnBadRandomness checks that openxor generate reads its
// randomness through the health tests, and that when they fail it stops
// without leaving behind either of the vaults it had just created (white
// paper section 5).
func TestGenerateStopsOnBadRandomness(t *testing.T) {
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	jamie, sam := filepath.Join(dir, "jamie.oxv"), filepath.Join(dir, "sam.oxv")
	generate := []string{"generate", "--vault", jamie, "--name", "jamie", "--contact", "sam",
		"--contact-vault", sam, "--size", "64KB", "--password-file", pw}

	saved := systemRandom
	systemRandom = stuck{}
	out, errOut, code := run(t, "", generate...)
	systemRandom = saved
	if code != 1 || !strings.Contains(errOut, "failed a health test") {
		t.Fatalf("generate with broken randomness: code %d, want 1 and a health test failure\n%s%s", code, out, errOut)
	}
	if out != "" {
		t.Errorf("generate showed a pickup code although it stopped: %q", out)
	}
	for _, path := range []string{sam, jamie} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was left behind: %v", filepath.Base(path), err)
		}
	}
	if !strings.Contains(errOut, "were removed again") {
		t.Errorf("generate should say it removed both vaults again:\n%s", errOut)
	}

	// With working randomness, the same command then succeeds.
	if out, errOut, code := run(t, "", generate...); code != 0 || len(strings.Fields(out)) != 5 {
		t.Fatalf("generate again with working randomness: code %d\n%s%s", code, out, errOut)
	}
}

func TestCheckVectorsFindsMistakes(t *testing.T) {
	load := func() *vectors.File {
		f, err := vectors.Load()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if err := checkVectors(load()); err != nil {
		t.Fatal(err)
	}
	mistakes := map[string]func(f *vectors.File){
		"MAC tag":        func(f *vectors.File) { f.MAC[0].Tag[0] ^= 1 },
		"MAC message":    func(f *vectors.File) { f.MAC[2].Message[0] ^= 1 },
		"message bytes":  func(f *vectors.File) { f.Messages[0].Binary[9] ^= 1 },
		"pad":            func(f *vectors.File) { f.Messages[1].Pad[40] ^= 1 },
		"line":           func(f *vectors.File) { f.Messages[0].Line += "A" },
		"block":          func(f *vectors.File) { f.Messages[2].Block = strings.ToLower(f.Messages[2].Block) },
		"content":        func(f *vectors.File) { f.Messages[2].Content[0] ^= 1 },
		"no vectors":     func(f *vectors.File) { f.MAC = nil },
		"no messages":    func(f *vectors.File) { f.Messages = nil },
		"wrong kind":     func(f *vectors.File) { f.Messages[2].Kind = "text" },
		"wrong filename": func(f *vectors.File) { f.Messages[2].FileName = "other.txt" },
	}
	for name, change := range mistakes {
		f := load()
		change(f)
		if err := checkVectors(f); err == nil {
			t.Errorf("checkVectors didn't notice a changed %s", name)
		}
	}
}

func TestWrap(t *testing.T) {
	got := wrap("one two three four five\nsix", 9)
	want := []string{"one two", "three", "four five", "six"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A line never breaks inside "P = NP".
	got = wrap("so the shards are P = NP-proof, as long as", 20)
	want = []string{"so the shards are", "P = NP-proof, as", "long as"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMemory(t *testing.T) {
	free, total := memory()
	t.Logf("%s: %d bytes free, %d bytes in all", runtime.GOOS, free, total)
	switch runtime.GOOS {
	case "linux", "windows":
		if free == 0 || total == 0 || free > total {
			t.Errorf("free %d, total %d", free, total)
		}
	case "darwin":
		if total == 0 {
			t.Error("couldn't find how much memory this Mac has")
		}
	}
}

// TestSelftestRealSettings runs selftest with the real Argon2id settings, so
// the test log shows how long unlocking takes on each test machine. A slow
// machine may fail the unlocking check, but nothing else.
func TestSelftestRealSettings(t *testing.T) {
	if testing.Short() {
		t.Skip("uses up to 1 GiB of memory and several seconds")
	}
	saved := testSettings
	testSettings = nil
	defer func() { testSettings = saved }()
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"selftest"}, "the standard settings (256.0 MB of memory, 3 passes over it)"},
		{[]string{"selftest", "--harder"}, "the --harder settings (1.0 GB of memory, 4 passes over it)"},
	} {
		out, errOut, code := run(t, "", c.args...)
		name := "openxor " + strings.Join(c.args, " ")
		t.Logf("%s: exit code %d\n%s%s", name, code, out, errOut)
		if !strings.Contains(flat(out), c.says) {
			t.Errorf("%s should say %q", name, c.says)
		}
		if fails := strings.Count(out, "✗"); fails > 1 || fails == 1 && !strings.Contains(out, "✗ Unlocking") {
			t.Errorf("%s: only unlocking may fail on a slow machine", name)
		}
	}
}
