// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openxor.com/internal/hwrand"
	"openxor.com/shard"
)

// onlyOriginal fails the test unless dir holds nothing but the file name,
// still with content in it.
func onlyOriginal(t *testing.T, dir, name, content string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != name {
		t.Errorf("the folder should hold only %s, but it holds %q", name, names)
	}
	if string(readBytes(t, filepath.Join(dir, name))) != content {
		t.Errorf("%s was changed", name)
	}
}

// label reads whether the shard file at path is labelled as made from
// hardware randomness.
func label(t *testing.T, path string) bool {
	t.Helper()
	s, err := shard.Parse(readBytes(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return s.Hardware
}

// relabel changes the label of the shard file at path and computes its
// checksum again, as anyone who holds it could.
func relabel(t *testing.T, path string, hardware bool) {
	t.Helper()
	s, err := shard.Parse(readBytes(t, path))
	if err != nil {
		t.Fatal(err)
	}
	s.Hardware = hardware
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// useSource makes the test find only a source that reads raw noise from r.
func useSource(t *testing.T, name string, r io.Reader) {
	t.Helper()
	useHardware(t, func(string) []*hwrand.Source {
		s := hwrand.FromReader(name, "a source for this test", r, 4)
		s.Check()
		return []*hwrand.Source{s}
	})
}

// TestScrambleLabels checks that shards made from hardware randomness say so,
// in every shard file and when they are unscrambled. A label changed on one
// shard is refused, and so is a label changed on every shard given, because
// each shard's own check covers its header.
func TestScrambleLabels(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 3000)
	names := scrambleFile(t, writeFile(t, dir, "keys.txt", content), "--shards", "3", "--required", "2", "--out", dir)
	for _, name := range names {
		if !label(t, name) {
			t.Fatalf("%s isn't labelled as made from hardware randomness", name)
		}
	}
	restored := makeFolder(t, filepath.Join(dir, "restored"))
	_, errOut, code := run(t, "", "unscramble", names[2], names[0], "--out", restored)
	if code != 0 || !strings.Contains(errOut, `The shards are labelled "made from hardware randomness: P = NP-proof".`) {
		t.Fatalf("unscramble: code %d\n%s", code, errOut)
	}

	relabel(t, names[1], false)
	other := makeFolder(t, filepath.Join(dir, "other"))
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], "--out", other)
	if code != 1 || !strings.Contains(errOut, names[0]+" and "+names[1]+" say they come from the same scramble but disagree "+
		"about whether hardware randomness made them, so at least one of them was changed after it was made.") {
		t.Fatalf("unscramble with one shard relabelled: code %d\n%s", code, errOut)
	}

	relabel(t, names[0], false)
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], "--out", other)
	if code != 1 || !strings.Contains(errOut, "no shard you gave confirms any file openxor rebuilt from them") ||
		strings.Contains(errOut, "standard randomness") {
		t.Fatalf("unscramble with both shards relabelled: code %d\n%s", code, errOut)
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatalf("unscramble with both shards relabelled saved something: %v %v", entries, err)
	}
}

// TestScrambleNeedsHardware checks that openxor scramble makes nothing
// without hardware randomness, unless --standard-randomness is given, and
// that shards made that way are labelled.
func TestScrambleNeedsHardware(t *testing.T) {
	useHardware(t, noHardware)
	dir := t.TempDir()
	file := writeFile(t, dir, "taxes.pdf", "1040")
	_, errOut, code := run(t, "", "scramble", file, "--out", dir)
	if code != 1 || !strings.Contains(errOut, "✗ broken noise") {
		t.Fatalf("scramble without hardware randomness: code %d\n%s", code, errOut)
	}
	for _, want := range []string{"found no hardware randomness here that it can use, so it made no shards.",
		"one shard fewer than it takes to rebuild taxes.pdf could work the seed out",
		"run the same command again with --standard-randomness.", "give its path with --rng."} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("scramble without hardware randomness should say %q:\n%s", want, errOut)
		}
	}
	onlyOriginal(t, dir, "taxes.pdf", "1040")

	// A typed secret is refused before it is typed.
	_, errOut, code = runScript(t, newScript("my recovery phrase", "my recovery phrase"), "scramble", "--out", dir)
	if code != 1 || !strings.Contains(errOut, "so it made no shards") || strings.Contains(errOut, "Type the secret") {
		t.Fatalf("scramble a typed secret without hardware randomness: code %d\n%s", code, errOut)
	}
	onlyOriginal(t, dir, "taxes.pdf", "1040")

	out, errOut, code := run(t, "", "scramble", file, "--out", dir, "--standard-randomness")
	if code != 0 || !strings.Contains(flat(errOut), `Randomness: this computer's standard generator only, so these shards are labelled "standard randomness: not P = NP-proof".`) {
		t.Fatalf("scramble --standard-randomness: code %d\n%s", code, errOut)
	}
	names := outputLines(out)
	for _, name := range names {
		if label(t, name) {
			t.Fatalf("%s is labelled as made from hardware randomness", name)
		}
	}
	restored := makeFolder(t, filepath.Join(dir, "restored"))
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], "--out", restored)
	if code != 0 || !strings.Contains(flat(errOut), `The shards are labelled "standard randomness: not P = NP-proof".`) {
		t.Fatalf("unscramble: code %d\n%s", code, errOut)
	}
}

// TestScrambleStopsCleanly checks that when the hardware randomness fails a
// health test or stops sending part way, or Ctrl-C is pressed, openxor
// scramble leaves no shard file behind, leaves the original as it was, and
// says so.
func TestScrambleStopsCleanly(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 200000)
	file := writeFile(t, dir, "big.bin", content)
	noise := make([]byte, 100<<10)
	rand.Read(noise)

	stop := make(chan struct{})
	saved := interrupts
	interrupts = func() (<-chan struct{}, func()) { return stop, func() {} }
	t.Cleanup(func() { interrupts = saved })

	cases := []struct {
		name string
		src  io.Reader
		says []string
	}{
		{"a health test fails", &goesStuck{n: 64 << 10}, []string{
			"stopped: the randomness failed a health test, so openxor didn't finish the shards.",
			"Flaky noise failed a health test: the byte 0x00 came", "Try again. If it happens again, run openxor selftest"}},
		{"the source stops sending", bytes.NewReader(noise), []string{
			"stopped before the shards were finished (flaky noise: it stopped sending bytes)."}},
		{"Ctrl-C", &pressesCtrlC{n: 64 << 10, stop: stop}, []string{
			"stopped, because you pressed Ctrl-C."}},
	}
	for _, c := range cases {
		useSource(t, "flaky noise", c.src)
		_, errOut, code := run(t, "", "scramble", file, "--out", dir)
		if code != 1 {
			t.Errorf("%s: code %d, want 1\n%s", c.name, code, errOut)
		}
		for _, want := range append(c.says, "No shard files were saved, and big.bin is untouched.") {
			if !strings.Contains(flat(errOut), want) {
				t.Errorf("%s: scramble should say %q:\n%s", c.name, want, errOut)
			}
		}
		onlyOriginal(t, dir, "big.bin", content)
	}
}

// pressesCtrlC gives random bytes, and once it has given n, presses Ctrl-C
// by closing stop.
type pressesCtrlC struct {
	n    int
	stop chan struct{}
	once sync.Once
}

func (p *pressesCtrlC) Read(b []byte) (int, error) {
	rand.Read(b)
	if p.n -= len(b); p.n <= 0 {
		p.once.Do(func() { close(p.stop) })
	}
	return len(b), nil
}

// TestSaveShardsStops checks that Ctrl-C while the shards are being saved
// removes the ones already saved.
func TestSaveShardsStops(t *testing.T) {
	dir := t.TempDir()
	shards, err := shard.Scramble(shard.Secret{Kind: shard.Text, Content: []byte("x")}, 2, 3,
		shard.Randomness{Set: rand.Reader, Coefficients: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	names, err := shardNames(dir, "secret", 3)
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	err = saveShards(names, shards, func() bool {
		asked++
		return asked == 3 // after two shards are saved
	})
	if !errors.Is(err, errInterrupted) {
		t.Fatalf("got %v, want errInterrupted", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("shards were left behind: %v %v", entries, err)
	}
}

// TestScrambleLongWait checks what openxor scramble says when making the
// randomness takes more than 10 minutes, here at testSpeed: how long it
// takes, how to stop it, and how to make it quicker. Then it goes on.
func TestScrambleLongWait(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "video.mov", randomText(t, 300000))
	out, errOut, code := run(t, "", "scramble", file, "--shards", "5", "--required", "3", "--out", dir)
	if code != 0 || len(outputLines(out)) != 5 {
		t.Fatalf("scramble: code %d\n%s", code, errOut)
	}
	// The shared block is 303,104 bytes, and each byte needs 2 coefficients.
	// Each of the 5 shards also needs 64 bytes for its keys and pad.
	for _, want := range []string{
		"These shards need 592.3 KB of randomness: 2 random bytes for each byte in a shard, one fewer than " +
			"the 3 shards it takes to rebuild video.mov, plus 64 bytes for each shard's checks. Making it takes " +
			"about 25 minutes here, at 400 bytes per second.",
		"openxor will keep going. To stop at any time, press Ctrl-C: openxor then saves no shards.",
		"Fewer required shards are quicker: with --required 2, it takes about 13 minutes.",
		"✓ Made 592.3 KB of randomness for the shards in",
	} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("scramble should say %q:\n%s", want, errOut)
		}
	}
}

// TestMenuScrambleLongWait checks that the menu asks whether to wait when
// making the randomness takes more than 10 minutes, and does what is chosen.
func TestMenuScrambleLongWait(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, dir, "video.mov", randomText(t, 300000))
	makeFolder(t, "second")
	makeFolder(t, "third")
	// Scramble (3) a file (1) into 2 shards, both needed (1), here (Enter),
	// and use the standard randomness instead (2). Then the same into second,
	// cancelling (3); then into third, waiting (1); then quit (5).
	s := newScript(
		"3", "1", "video.mov", "1", "", "2",
		"3", "1", "video.mov", "1", "second", "3",
		"3", "1", "video.mov", "1", "third", "1",
		"5",
	)
	_, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, want := range []string{
		"Making P = NP-proof shards of video.mov takes about 13 minutes here.",
		"1) wait about 13 minutes for P = NP-proof shards",
		`2) use the standard randomness instead, labelled "standard randomness: not P = NP-proof"`,
		"3) cancel, and make nothing",
		"Cancelled. No shards were made, and video.mov is untouched.",
	} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("the menu should say %q:\n%s", want, errOut)
		}
	}
	if label(t, "video.mov.shard-1-of-2.oxs") || label(t, "video.mov.shard-2-of-2.oxs") {
		t.Error("shards made with the standard randomness are labelled as made from hardware randomness")
	}
	if entries, err := os.ReadDir("second"); err != nil || len(entries) != 0 {
		t.Errorf("cancelling left files behind: %v %v", entries, err)
	}
	if !label(t, filepath.Join("third", "video.mov.shard-1-of-2.oxs")) {
		t.Error("shards made after waiting aren't labelled as made from hardware randomness")
	}
}

// TestMenuScrambleNoHardware checks that the menu asks before making shards
// from the standard randomness alone, and labels them if it does.
func TestMenuScrambleNoHardware(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	useHardware(t, noHardware)
	writeFile(t, dir, "taxes.pdf", "1040")
	// Scramble (3) a file (1) into 2 shards, both needed (1), here (Enter),
	// then go back (2) when told there's no hardware randomness, and quit (5).
	_, errOut, code := runScript(t, newScript("3", "1", "taxes.pdf", "1", "", "2", "5"))
	if code != 0 || !strings.Contains(flat(errOut), "openxor found no hardware randomness here that it can use. Shards made from") {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	onlyOriginal(t, dir, "taxes.pdf", "1040")
	// Again, making them anyway (1).
	_, errOut, code = runScript(t, newScript("3", "1", "taxes.pdf", "1", "", "1", "5"))
	if code != 0 || !strings.Contains(flat(errOut), `these shards are labelled "standard randomness: not P = NP-proof"`) {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if label(t, "taxes.pdf.shard-1-of-2.oxs") {
		t.Error("shards made with the standard randomness are labelled as made from hardware randomness")
	}
}

// TestOldShardFormat checks what unscramble says about a shard in the format
// from before the first release, and one from a newer openxor.
func TestOldShardFormat(t *testing.T) {
	dir := t.TempDir()
	names := scrambleFile(t, writeFile(t, dir, "a.txt", "first"), "--out", dir)
	b := readBytes(t, names[0])
	for _, c := range []struct {
		version byte
		says    string
	}{
		{1, "was made by a test version of openxor from before its first release"},
		{shard.Version + 1, "was made by a newer version of openxor; use the latest openxor"},
	} {
		b[4] = c.version
		if err := os.WriteFile(names[0], b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := run(t, "", "unscramble", names[0], names[1], "--out", dir); code != 1 || !strings.Contains(errOut, c.says) {
			t.Errorf("version %d: code %d\n%s", c.version, code, errOut)
		}
	}
}
