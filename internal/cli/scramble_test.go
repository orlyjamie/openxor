// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"openxor.com/shard"
)

// outputLines splits what a command printed into lines.
func outputLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		out = append(out, strings.TrimRight(line, "\r"))
	}
	return out
}

func makeFolder(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func randomText(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// scrambleFile runs openxor scramble and returns the shard files it lists.
func scrambleFile(t *testing.T, args ...string) []string {
	t.Helper()
	out, errOut, code := run(t, "", append([]string{"scramble"}, args...)...)
	if code != 0 {
		t.Fatalf("scramble %v: code %d, %s", args, code, errOut)
	}
	return outputLines(out)
}

func TestScrambleAndUnscrambleAFile(t *testing.T) {
	dir := t.TempDir()
	content := "pretend this is a PDF of a tax return\x00\x01\x02"
	taxes := writeFile(t, dir, "taxes.pdf", content)
	shards := makeFolder(t, filepath.Join(dir, "shards"))

	out, errOut, code := run(t, "", "scramble", taxes, "--out", shards)
	if code != 0 {
		t.Fatalf("scramble: %s", errOut)
	}
	t.Logf("scramble printed:\n%s%s", errOut, out)
	names := outputLines(out)
	want := []string{filepath.Join(shards, "taxes.pdf.shard-1-of-2.oxs"), filepath.Join(shards, "taxes.pdf.shard-2-of-2.oxs")}
	if !slices.Equal(names, want) {
		t.Fatalf("scramble listed %q, want %q", names, want)
	}
	for _, says := range []string{
		"Saved 2 shards",
		"Both are needed to rebuild taxes.pdf",
		"Randomness: test noise, mixed with this computer's standard generator, so these shards are P = NP-proof.",
		"from the 2 shards",
		"Keep each shard in a different place",
		"same cloud account",
		"2. Keep at least one shard where nobody else can read it, such as with you. Give it to unscramble " +
			"with the others: the check that taxes.pdf wasn't changed rests on it.",
		"did NOT delete taxes.pdf",
		"backups, the trash and cloud sync",
		"no password",
		"openxor unscramble taxes.pdf.shard-1-of-2.oxs taxes.pdf.shard-2-of-2.oxs",
	} {
		if !strings.Contains(flat(errOut), says) {
			t.Errorf("scramble should say %q:\n%s", says, errOut)
		}
	}
	if string(readBytes(t, taxes)) != content {
		t.Fatal("scramble changed or deleted the original")
	}
	for _, name := range names {
		b := readBytes(t, name)
		if bytes.Contains(b, []byte("pretend this is a PDF")) || bytes.Contains(b, []byte("taxes.pdf")) {
			t.Fatalf("%s shows the file's contents or name", name)
		}
	}

	restored := makeFolder(t, filepath.Join(dir, "restored"))
	if _, errOut, code := run(t, "", "unscramble", names[0], "--out", restored); code != 1 || !strings.Contains(errOut, "this needs 2 shards; you gave 1.") {
		t.Fatalf("one shard of two: code %d, %s", code, errOut)
	}
	if _, errOut, code := run(t, "", "unscramble", names[0], names[0], "--out", restored); code != 1 || !strings.Contains(errOut, "counts once") {
		t.Fatalf("the same shard twice: code %d, %s", code, errOut)
	}

	// Renamed shards still rebuild the file under its original name.
	renamed := filepath.Join(dir, "drawer.oxs")
	if err := os.Rename(names[1], renamed); err != nil {
		t.Fatal(err)
	}
	_, errOut, code = run(t, "", "unscramble", renamed, names[0], "--out", restored)
	if code != 0 || !strings.Contains(errOut, "Rebuilt taxes.pdf") || !strings.Contains(errOut, `The shards are labelled "made from hardware randomness: P = NP-proof".`) {
		t.Fatalf("unscramble: code %d, %s", code, errOut)
	}
	t.Logf("unscramble printed:\n%s", errOut)
	if want := "Both shards you gave confirm it, each with its own one-time check. If at least one of them " +
		"reached you without anyone else reading it, such as one you kept yourself, this is what was scrambled. " +
		"The chance that it isn't is far too small to matter (white paper section 4.4)."; !strings.Contains(flat(errOut), want) {
		t.Errorf("unscramble should say %q:\n%s", want, errOut)
	}
	if got := string(readBytes(t, filepath.Join(restored, "taxes.pdf"))); got != content {
		t.Fatalf("rebuilt file differs: %q", got)
	}

	// Nothing is ever overwritten.
	if _, errOut, code := run(t, "", "unscramble", "--out", restored, names[0], renamed); code != 1 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("unscramble over an existing file: code %d, %s", code, errOut)
	}
	before := readBytes(t, names[0])
	if _, errOut, code := run(t, "", "scramble", taxes, "--out", shards); code != 1 || !strings.Contains(errOut, "never overwrites a shard") {
		t.Fatalf("scramble over existing shards: code %d, %s", code, errOut)
	}
	if !bytes.Equal(readBytes(t, names[0]), before) {
		t.Fatal("a second scramble changed an existing shard")
	}
}

// TestScrambleClearsShards checks that once scramble has saved the shards, it
// sets to zero everything it held of them: the shard bytes, and each shard's
// own key, own check and naming check, which are secret (white paper section
// 10, scramble step 9).
func TestScrambleClearsShards(t *testing.T) {
	var made []shard.Shard
	saved := madeShards
	madeShards = func(shards []shard.Shard) { made = shards }
	t.Cleanup(func() { madeShards = saved })
	dir := t.TempDir()
	names := scrambleFile(t, writeFile(t, dir, "keys.txt", randomText(t, 2000)), "--shards", "3", "--required", "2", "--out", dir)
	if len(made) != 3 || len(names) != 3 {
		t.Fatalf("scramble made %d shards and listed %d files, want 3 of each", len(made), len(names))
	}
	for i, s := range made {
		// MarshalBinary writes the shard bytes and the checks as the shard
		// holds them, between the header and the checksum.
		b, err := s.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if held := b[shard.HeaderSize : len(b)-shard.SumSize]; !bytes.Equal(held, make([]byte, len(held))) {
			t.Errorf("shard %d: scramble left its shard bytes or checks in memory", i+1)
		}
		// The saved file holds them, so they weren't zero to begin with.
		f := readBytes(t, names[i])
		if kept := f[shard.HeaderSize : len(f)-shard.SumSize]; bytes.Equal(kept, make([]byte, len(kept))) {
			t.Errorf("%s holds only zeros", names[i])
		}
	}
}

func TestSpareShards(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 100000)
	will := writeFile(t, dir, "will.pdf", content)
	// Flags may come after the file, as the website shows.
	names := scrambleFile(t, will, "--shards", "3", "--required", "2", "--out", dir)
	if len(names) != 3 || filepath.Base(names[2]) != "will.pdf.shard-3-of-3.oxs" {
		t.Fatalf("scramble listed %q", names)
	}

	for i, pair := range [][2]int{{0, 1}, {0, 2}, {2, 1}} {
		restored := makeFolder(t, filepath.Join(dir, fmt.Sprintf("pair-%d", i)))
		if _, errOut, code := run(t, "", "unscramble", names[pair[0]], names[pair[1]], "--out", restored); code != 0 {
			t.Fatalf("shards %v: %s", pair, errOut)
		}
		if string(readBytes(t, filepath.Join(restored, "will.pdf"))) != content {
			t.Fatalf("shards %v rebuilt a different file", pair)
		}
	}

	// A damaged shard is refused, and named: it might be the shard the check
	// rests on. Nothing is saved.
	b := readBytes(t, names[1])
	b[len(b)/2] ^= 1
	if err := os.WriteFile(names[1], b, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := makeFolder(t, filepath.Join(dir, "with-damage"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[1], names[2], "--out", restored)
	for _, want := range []string{
		names[1] + " is damaged: its checksum doesn't match its contents, or it holds values no shard can have.",
		"openxor won't rebuild while a damaged shard is given, because it might be the shard the check rests on. " +
			"To rebuild from the other shards anyway, add --skip-damaged.",
	} {
		if code != 1 || !strings.Contains(flat(errOut), want) {
			t.Errorf("damaged shard: code %d, and unscramble should say %q:\n%s", code, want, errOut)
		}
	}
	if strings.Contains(errOut, names[0]+" is damaged") || strings.Contains(errOut, names[2]+" is damaged") {
		t.Errorf("unscramble called an undamaged shard damaged:\n%s", errOut)
	}
	if entries, err := os.ReadDir(restored); err != nil || len(entries) != 0 {
		t.Fatalf("unscramble with a damaged shard saved something: %v %v", entries, err)
	}

	// With --skip-damaged it is left out, the spare covers for it, and
	// unscramble says what the check now rests on.
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], names[2], "--skip-damaged", "--out", restored)
	if code != 0 || string(readBytes(t, filepath.Join(restored, "will.pdf"))) != content {
		t.Fatalf("damaged shard with a spare and --skip-damaged: code %d, %s", code, errOut)
	}
	for _, want := range []string{
		"Left out " + names[1] + ": it is damaged. The check now rests on the other shards only, so trust the " +
			"result only if one of them reached you without anyone else reading it.",
		"Both undamaged shards you gave confirm it, each with its own one-time check.",
	} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("unscramble --skip-damaged should say %q:\n%s", want, errOut)
		}
	}
	t.Logf("unscramble --skip-damaged with a damaged shard printed:\n%s", errOut)

	// Without the spare there aren't enough.
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], "--skip-damaged", "--out", restored)
	if code != 1 || !strings.Contains(flat(errOut), "Left out "+names[1]+": it is damaged.") ||
		!strings.Contains(errOut, "this needs 2 shards; you gave 1 that can be used") || !strings.Contains(errOut, "scrambled into 3 shards, and any 2 of them rebuild it") {
		t.Fatalf("damaged shard without a spare: code %d, %s", code, errOut)
	}
	if strings.Contains(errOut, "trust the result") {
		t.Errorf("unscramble talks about trusting a result it didn't give:\n%s", errOut)
	}
	t.Logf("unscramble with a damaged shard and no spare printed:\n%s", errOut)
}

// TestUnscrambleDamagedShards checks that unscramble names every damaged
// shard given, and no other, and saves nothing; and that with --skip-damaged
// and only damaged shards, it says there is nothing to rebuild from.
func TestUnscrambleDamagedShards(t *testing.T) {
	dir := t.TempDir()
	names := scrambleFile(t, writeFile(t, dir, "keys.txt", randomText(t, 2000)), "--shards", "3", "--required", "2", "--out", dir)
	for _, name := range names[1:] {
		b := readBytes(t, name)
		b[len(b)-1] ^= 0x80 // in the checksum
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := makeFolder(t, filepath.Join(dir, "out"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[1], names[2], "--out", out)
	if code != 1 || strings.Contains(errOut, names[0]+" is damaged") || !strings.Contains(flat(errOut), "add --skip-damaged.") {
		t.Fatalf("two damaged shards: code %d\n%s", code, errOut)
	}
	for _, name := range names[1:] {
		if !strings.Contains(flat(errOut), name+" is damaged: its checksum doesn't match its contents") {
			t.Errorf("unscramble should name %s as damaged:\n%s", name, errOut)
		}
	}
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
		t.Fatalf("unscramble with damaged shards saved something: %v %v", entries, err)
	}
	_, errOut, code = run(t, "", "unscramble", names[1], names[2], "--skip-damaged", "--out", out)
	if code != 1 || !strings.Contains(errOut, "every shard you gave is damaged, so there is nothing to rebuild from") {
		t.Fatalf("only damaged shards, with --skip-damaged: code %d\n%s", code, errOut)
	}
}

// changeOwnKey changes one bit of the own key of the shard file at path and
// computes its checksum again, as anyone holding the file could. Its header
// and shard bytes stay as they were.
func changeOwnKey(t *testing.T, path string) {
	t.Helper()
	b := readBytes(t, path)
	s, err := shard.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	b[shard.HeaderSize+len(s.Data)] ^= 1
	sum := sha256.Sum256(b[:len(b)-shard.SumSize])
	copy(b[len(b)-shard.SumSize:], sum[:])
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDeliberatelyChangedShard checks that a shard changed on purpose, with
// its checksum computed again, doesn't change what is rebuilt, and that
// unscramble never names an honest shard. Shard 2's bytes are changed. Given
// with shard 1 only, no shard confirms the rebuild, and unscramble refuses.
// Given with shards 1 and 3 too, the rebuild from shards 1 and 3 is the right
// file, and every shard confirms it, shard 2 included, because its own check
// covers its header and the rebuilt file, not its shard bytes. Then
// unscramble names shard 2.
func TestDeliberatelyChangedShard(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 5000)
	names := scrambleFile(t, writeFile(t, dir, "keys.txt", content), "--shards", "3", "--required", "2", "--out", dir)

	// Change shard 2 and fix its checksum, as someone altering it on purpose would.
	s, err := shard.Parse(readBytes(t, names[1]))
	if err != nil {
		t.Fatal(err)
	}
	s.Data[10] ^= 0x20
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(names[1], b, 0o600); err != nil {
		t.Fatal(err)
	}

	restored := makeFolder(t, filepath.Join(dir, "restored"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[1], "--out", restored)
	if code != 1 || !strings.Contains(errOut, "no shard you gave confirms any file openxor rebuilt from them, so at least "+
		"one shard was made up or changed, or they don't belong together. If you have other shards from the same scramble, try those") {
		t.Fatalf("two shards, one changed: code %d, %s", code, errOut)
	}
	if entries, err := os.ReadDir(restored); err != nil || len(entries) != 0 {
		t.Fatalf("unscramble with a changed shard saved something: %v %v", entries, err)
	}

	_, errOut, code = run(t, "", "unscramble", names[1], names[0], names[2], "--out", restored)
	if code != 0 {
		t.Fatalf("three shards, one changed: code %d, %s", code, errOut)
	}
	t.Logf("unscramble with a changed shard and two others printed:\n%s", errOut)
	// What it says about shard 2 holds only if one of the shards given reached
	// you unread, so it comes after the confirmation, and says so itself.
	confirmed := "All 3 shards you gave confirm it, each with its own one-time check."
	named := names[1] + " confirmed the rebuilt file, like every shard you gave, but it fails a second check, whose " +
		"key is inside the rebuilt file. So if at least one of the shards you gave reached you without anyone else " +
		"reading it, this shard isn't exactly as scramble made it, but the change didn't affect the rebuilt file."
	for _, want := range []string{confirmed, named} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("unscramble should say %q:\n%s", want, errOut)
		}
	}
	if strings.Index(flat(errOut), named) < strings.Index(flat(errOut), confirmed) {
		t.Errorf("unscramble should name the shard after saying what confirms the rebuilt file:\n%s", errOut)
	}
	for _, honest := range []string{names[0], names[2]} {
		if strings.Contains(flat(errOut), honest+" confirmed the rebuilt file") {
			t.Errorf("unscramble named %s, which wasn't changed:\n%s", honest, errOut)
		}
	}
	for _, old := range []string{"fingerprint", "doesn't fit", "fit together", "fit with"} {
		if strings.Contains(errOut, old) {
			t.Errorf("unscramble says %q, as format 2 did:\n%s", old, errOut)
		}
	}
	if string(readBytes(t, filepath.Join(restored, "keys.txt"))) != content {
		t.Fatal("rebuilt a different file")
	}
}

// TestUnscrambleDisagree checks that when some shards confirm a rebuild and
// others don't, unscramble refuses, says which shards confirmed which
// rebuild, and saves nothing. Here shard 3's own key was changed, so it
// confirms no rebuild, though every rebuild is the right file.
func TestUnscrambleDisagree(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 2000)
	names := scrambleFile(t, writeFile(t, dir, "keys.txt", content), "--shards", "3", "--required", "2", "--out", dir)
	changeOwnKey(t, names[2])
	out := makeFolder(t, filepath.Join(dir, "out"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[1], names[2], "--out", out)
	if code != 1 || strings.Contains(errOut, "✓") || strings.Contains(errOut, content) {
		t.Fatalf("one shard's own key changed: code %d\n%s", code, errOut)
	}
	t.Logf("unscramble with one shard's own key changed printed:\n%s", errOut)
	for _, want := range []string{
		"openxor: no rebuild is confirmed by every shard you gave.",
		fmt.Sprintf("Rebuilt from %s and %s: confirmed by %s and %s, but not by %s.", names[0], names[1], names[0], names[1], names[2]),
		fmt.Sprintf("Rebuilt from %s and %s: confirmed by %s and %s, but not by %s.", names[0], names[2], names[0], names[1], names[2]),
		fmt.Sprintf("Rebuilt from %s and %s: confirmed by %s and %s, but not by %s.", names[1], names[2], names[0], names[1], names[2]),
		"At least one shard was made up or changed, and openxor can't tell which. Shards that agree with each " +
			"other aren't necessarily honest. Don't leave shards out just to make this message go away. If you try " +
			"again without some, keep in any shard that nobody else could have read: the check rests on it.",
	} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("unscramble should say %q:\n%s", want, errOut)
		}
	}
	if strings.Contains(errOut, "lists at most") || strings.Contains(errOut, "tried 1,000") {
		t.Errorf("unscramble says it stopped early, with 3 combinations:\n%s", errOut)
	}
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
		t.Fatalf("unscramble saved something: %v %v", entries, err)
	}
}

// TestUnscrambleTriesAtMost1000 checks that when no shard given confirms any
// rebuild, unscramble refuses, and says so when it stopped after 1,000 of
// more ways to combine them. Here every shard of a 3-of-20 scramble given was
// relabelled, which each shard's own check covers.
func TestUnscrambleTriesAtMost1000(t *testing.T) {
	dir := t.TempDir()
	names := writeShards(t, dir, shard.Secret{Kind: shard.Text, Content: []byte("a typed secret")}, 3, 20)
	for _, name := range names {
		relabel(t, name, true)
	}
	out, errOut, code := run(t, "", append([]string{"unscramble", "--out", dir}, names...)...)
	if code != 1 || out != "" || !strings.Contains(errOut, "no shard you gave confirms any file openxor rebuilt from them") ||
		!strings.Contains(errOut, "openxor tried 1,000 of the more than 1,000 ways to combine them") {
		t.Fatalf("every shard relabelled: code %d, %q\n%s", code, out, errOut)
	}
}

func TestMixedScrambles(t *testing.T) {
	dir := t.TempDir()
	a := scrambleFile(t, writeFile(t, dir, "a.txt", "first"), "--out", dir)
	b := scrambleFile(t, writeFile(t, dir, "b.txt", "second"), "--out", dir)
	_, errOut, code := run(t, "", "unscramble", a[0], b[1], "--out", dir)
	if code != 1 || !strings.Contains(errOut, "come from different scrambles") {
		t.Fatalf("mixed shards: code %d, %s", code, errOut)
	}
}

// tree lists the files and folders under root, with each file's contents.
// Folders end in a slash. Links are left out.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			got[filepath.ToSlash(rel)+"/"] = ""
		case d.Type().IsRegular():
			got[filepath.ToSlash(rel)] = string(readBytes(t, path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestScrambleAFolder(t *testing.T) {
	dir := t.TempDir()
	src := makeFolder(t, filepath.Join(dir, "My Folder"))
	for _, f := range [][2]string{
		{"a.txt", "hello"},
		{"empty.txt", ""},
		{"sub/b.bin", randomText(t, 70000)},
		{"sub/deeper/c.txt", "deep"},
		{"résumé.txt", "a name that isn't plain ASCII"},
	} {
		path := filepath.Join(src, filepath.FromSlash(f[0]))
		makeFolder(t, filepath.Dir(path))
		writeFile(t, filepath.Dir(path), filepath.Base(path), f[1])
	}
	makeFolder(t, filepath.Join(src, "empty folder"))
	linked := os.Symlink("a.txt", filepath.Join(src, "link")) == nil

	shards := makeFolder(t, filepath.Join(dir, "shards"))
	out, errOut, code := run(t, "", "scramble", "--shards", "3", "--required", "2", src, "--out", shards)
	if code != 0 {
		t.Fatalf("scramble: %s", errOut)
	}
	names := outputLines(out)
	if len(names) != 3 || filepath.Base(names[0]) != "My Folder.shard-1-of-3.oxs" {
		t.Fatalf("scramble listed %q", names)
	}
	if !strings.Contains(errOut, "did NOT delete the folder My Folder") {
		t.Errorf("scramble should say the folder is still there:\n%s", errOut)
	}
	if !strings.Contains(errOut, "from every\n  combination of 2 shards (3 combinations), and every one matched") {
		t.Errorf("scramble should say how it checked the shards:\n%s", errOut)
	}
	if linked && !strings.Contains(errOut, "Left out link") {
		t.Errorf("scramble should say it left out the link:\n%s", errOut)
	}

	restored := makeFolder(t, filepath.Join(dir, "restored"))
	_, errOut, code = run(t, "", "unscramble", names[2], names[0], "--out", restored)
	if code != 0 || !strings.Contains(errOut, "Rebuilt the folder My Folder (5 files)") {
		t.Fatalf("unscramble: code %d, %s", code, errOut)
	}
	want := tree(t, src)
	if got := tree(t, filepath.Join(restored, "My Folder")); !maps.Equal(got, want) {
		t.Fatalf("restored folder differs:\ngot  %q\nwant %q", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
	if _, errOut, code := run(t, "", "unscramble", names[1], names[0], "--out", restored); code != 1 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("unscramble over an existing folder: code %d, %s", code, errOut)
	}
}

// writeShards scrambles s and saves the shards in dir, returning their paths.
func writeShards(t *testing.T, dir string, s shard.Secret, k, n int) []string {
	t.Helper()
	shards, err := shard.Scramble(s, k, n, shard.Randomness{Set: rand.Reader, Coefficients: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, sh := range shards {
		b, err := sh.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(dir, fmt.Sprintf("test.shard-%d-of-%d.oxs", sh.Number, n))
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	return names
}

// tarOf writes a tar archive of hdrs, as a broken or hostile tool might. Each
// regular file holds "x".
func tarOf(t *testing.T, hdrs ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hdrs {
		var data []byte
		if h.Typeflag == tar.TypeReg {
			data = []byte("x")
			h.Size = 1
		}
		h.ModTime = time.Unix(1_700_000_000, 0)
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("%q: %v", h.Name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUnscrambleRefusesUnsafeFolders(t *testing.T) {
	cases := []struct {
		name string
		hdr  tar.Header
		says string
	}{
		{"parent folder", tar.Header{Name: "../evil.txt", Typeflag: tar.TypeReg}, "reach outside the folder"},
		{"absolute path", tar.Header{Name: "/tmp/evil.txt", Typeflag: tar.TypeReg}, "reach outside the folder"},
		{"parent folder later on", tar.Header{Name: "a/../../evil.txt", Typeflag: tar.TypeReg}, "reach outside the folder"},
		{"parent folder with backslashes", tar.Header{Name: `..\..\evil.txt`, Typeflag: tar.TypeReg}, "reach outside the folder"},
		{"parent folder as a folder", tar.Header{Name: "../evil/", Typeflag: tar.TypeDir}, "reach outside the folder"},
		{"link out", tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../../.."}, "is a link, a device"},
		{"hard link out", tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "../outside.txt"}, "is a link, a device"},
		{"device", tar.Header{Name: "dev", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}, "is a link, a device"},
		{"pipe", tar.Header{Name: "pipe", Typeflag: tar.TypeFifo}, "is a link, a device"},
		{"dot", tar.Header{Name: "./", Typeflag: tar.TypeDir}, "unsafe name"},
		{"control character", tar.Header{Name: "a\x01b.txt", Typeflag: tar.TypeReg}, "unsafe name"},
		{"twice", tar.Header{Name: "ok.txt", Typeflag: tar.TypeReg}, "twice"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		// A good file first, to show nothing is written before every entry is checked.
		archive := tarOf(t, tar.Header{Name: "ok.txt", Typeflag: tar.TypeReg}, c.hdr)
		names := writeShards(t, dir, shard.Secret{Kind: shard.Folder, Name: "evil", Content: archive}, 2, 2)
		out := makeFolder(t, filepath.Join(dir, "a", "b", "out"))
		_, errOut, code := run(t, "", "unscramble", names[0], names[1], "--out", out)
		if code != 1 || !strings.Contains(errOut, c.says) {
			t.Errorf("%s: code %d, %s", c.name, code, errOut)
		}
		if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
			t.Errorf("%s: something was written: %v %v", c.name, entries, err)
		}
		for _, outside := range []string{"evil.txt", "a/evil.txt", "a/b/evil.txt", "a/evil", "a/b/evil", "outside.txt"} {
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(outside))); err == nil {
				t.Errorf("%s: %s was created outside the output folder", c.name, outside)
			}
		}
	}
}

func TestUnscrambleOddNames(t *testing.T) {
	dir := t.TempDir()
	archive := tarOf(t,
		tar.Header{Name: "C:/x.txt", Typeflag: tar.TypeReg},
		tar.Header{Name: "CON", Typeflag: tar.TypeReg},
		tar.Header{Name: "a<b>.txt", Typeflag: tar.TypeReg},
	)
	names := writeShards(t, dir, shard.Secret{Kind: shard.Folder, Name: "odd", Content: archive}, 2, 3)
	out := makeFolder(t, filepath.Join(dir, "out"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[2], "--out", out)
	if code != 0 {
		t.Fatalf("unscramble: %s", errOut)
	}
	want := map[string]string{"./": "", "C:/": "", "C:/x.txt": "x", "CON": "x", "a<b>.txt": "x"}
	if runtime.GOOS == "windows" {
		want = map[string]string{"./": "", "C_/": "", "C_/x.txt": "x", "_CON": "x", "a_b_.txt": "x"}
		if !strings.Contains(errOut, "couldn't be used as a name on this computer") {
			t.Errorf("unscramble should say which names it changed:\n%s", errOut)
		}
	}
	if got := tree(t, filepath.Join(out, "odd")); !maps.Equal(got, want) {
		t.Fatalf("restored %q, want %q", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
}

func TestLocalFileName(t *testing.T) {
	cases := [][2]string{{"taxes.pdf", "taxes.pdf"}, {"a b", "a b"}, {"résumé.txt", "résumé.txt"}}
	if runtime.GOOS == "windows" {
		cases = append(cases, [2]string{"CON", "_CON"}, [2]string{"a:b", "a_b"}, [2]string{"what?", "what_"}, [2]string{"end.", "end._"}, [2]string{"end ", "end _"})
	} else {
		cases = append(cases, [2]string{"CON", "CON"}, [2]string{"a:b", "a:b"}, [2]string{"what?", "what?"})
	}
	for _, c := range cases {
		if got := localFileName(c[0]); got != c[1] {
			t.Errorf("localFileName(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestUnscrambleTypedText(t *testing.T) {
	dir := t.TempDir()
	names := writeShards(t, dir, shard.Secret{Kind: shard.Text, Content: []byte("correct horse battery staple")}, 2, 3)
	out, errOut, code := run(t, "", "unscramble", names[2], names[1])
	if code != 0 || strings.TrimSpace(out) != "correct horse battery staple" || !strings.Contains(errOut, "typed secret") {
		t.Fatalf("unscramble: code %d, %q, %s", code, out, errOut)
	}
	// These shards are labelled "standard randomness", so unscramble doesn't
	// claim that their checks are proven.
	want := "Both shards you gave confirm it, each with its own one-time check. If at least one of them reached " +
		"you without anyone else reading it, such as one you kept yourself, this is what was scrambled, unless " +
		"someone can work out the standard randomness the shards were made from, as a fast P = NP method might " +
		"(white paper section 4.4)."
	if !strings.Contains(flat(errOut), want) || strings.Contains(errOut, "far too small to matter") {
		t.Errorf("unscramble should say %q, and no more:\n%s", want, errOut)
	}
}

func TestScrambleMistakes(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "taxes.pdf", "1040")
	cases := []struct {
		args []string
		code int
		says string
	}{
		{[]string{"scramble", file, "--required", "1"}, 2, "--required must be at least 2"},
		{[]string{"scramble", file, "--shards", "3"}, 2, "for example --shards 3 --required 2"},
		{[]string{"scramble", file, "--shards", "2", "--required", "3"}, 2, "--required 3 is more than the 2 shards"},
		{[]string{"scramble", file, "--required", "3"}, 2, "use --shards to make more"},
		{[]string{"scramble", file, "--shards", "256", "--required", "2"}, 2, "at most 255"},
		{[]string{"scramble", file, "--shards", "1"}, 2, "--shards must be at least 2"},
		{[]string{"scramble", file, file}, 2, "one file or folder at a time"},
		{[]string{"scramble"}, 2, "in a terminal to type a secret"},
		{[]string{"scramble", filepath.Join(dir, "missing.pdf")}, 1, "there's no file or folder at"},
		{[]string{"scramble", file, "--out", filepath.Join(dir, "nowhere")}, 1, "doesn't exist"},
		{[]string{"scramble", file, "--out", file}, 1, "isn't a folder"},
		{[]string{"unscramble"}, 2, "name the shard files"},
		{[]string{"unscramble", file}, 1, "isn't an openxor shard"},
		{[]string{"unscramble", filepath.Join(dir, "missing.oxs")}, 1, "there's no file at"},
		{[]string{"unscramble", dir}, 1, "is a folder, not a shard"},
	}
	for _, c := range cases {
		_, errOut, code := run(t, "", c.args...)
		if code != c.code || !strings.Contains(errOut, c.says) {
			t.Errorf("%v: code %d, want %d; stderr %q should contain %q", c.args, code, c.code, errOut, c.says)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("mistakes left files behind: %v %v", entries, err)
	}
	if _, errOut, code := run(t, "", "scramble", "-h"); code != 0 || !strings.Contains(errOut, "type a secret") ||
		!strings.Contains(flat(errOut), "Keep at least one shard where nobody else can read it, such as with you.") {
		t.Fatalf("scramble -h: code %d, %s", code, errOut)
	}
	_, errOut, code := run(t, "", "unscramble", "-h")
	for _, want := range []string{
		"Usage: openxor unscramble SHARD... [--out DIR] [--skip-damaged]",
		"openxor accepts what it rebuilds only if every shard you give confirms it.",
		"Without such a shard, nothing stops them.",
		"--skip-damaged leaves damaged shards out instead, and the check then rests on the other shards only.",
		"-skip-damaged leave damaged shards out instead of refusing; the check then rests on the other shards only",
	} {
		if code != 0 || !strings.Contains(flat(errOut), want) {
			t.Errorf("unscramble -h: code %d, and it should say %q:\n%s", code, want, errOut)
		}
	}
	for _, old := range []string{"fingerprint", "fit together"} {
		if strings.Contains(errOut, old) {
			t.Errorf("unscramble -h says %q, as format 2 did:\n%s", old, errOut)
		}
	}
	if out, _, code := run(t, "", "help"); code != 0 || !strings.Contains(out, "openxor unscramble SHARD... [--out DIR] [--skip-damaged]") {
		t.Errorf("openxor help: code %d, and it should show --skip-damaged:\n%s", code, out)
	}
}

func TestParseInterleaved(t *testing.T) {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	out := flags.String("out", ".", "")
	n := flags.Int("shards", 2, "")
	rest, err := parseInterleaved(flags, []string{"a", "--out", "x", "b", "--shards=3", "--", "--shards", "-c"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rest, []string{"a", "b", "--shards", "-c"}) || *out != "x" || *n != 3 {
		t.Fatalf("got %q, out %q, shards %d", rest, *out, *n)
	}
}

func TestScrambleTypedSecret(t *testing.T) {
	dir := t.TempDir()
	phrase := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	// The first two don't match, so it asks again.
	s := newScript(phrase, phrase+" typo", phrase, phrase)
	out, errOut, code := runScript(t, s, "scramble", "--out", dir)
	if code != 0 {
		t.Fatalf("scramble: code %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "Those didn't match") || strings.Contains(errOut, "legal winner") {
		t.Errorf("scramble should ask again after a mismatch, without showing the secret:\n%s", errOut)
	}
	if !strings.Contains(errOut, "kept no other copy of your typed secret") {
		t.Errorf("scramble should say what to do with other copies:\n%s", errOut)
	}
	names := outputLines(out)
	if len(names) != 2 || filepath.Base(names[1]) != "secret.shard-2-of-2.oxs" {
		t.Fatalf("scramble listed %q", names)
	}
	out, errOut, code = run(t, "", "unscramble", names[1], names[0])
	if code != 0 || strings.TrimSpace(out) != phrase {
		t.Fatalf("unscramble: code %d, %q\n%s", code, out, errOut)
	}
}

func TestScrambleLongName(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("a", 236) + ".pdf"
	file := writeFile(t, dir, long, "a file with a very long name")
	names := scrambleFile(t, file, "--out", dir)
	for _, name := range names {
		if base := filepath.Base(name); len(base) > 255 || !strings.HasPrefix(base, "aaaa") {
			t.Fatalf("shard file name %q (%d bytes) is too long or lost the name", base, len(base))
		}
	}
	restored := makeFolder(t, filepath.Join(dir, "restored"))
	if _, errOut, code := run(t, "", "unscramble", names[0], names[1], "--out", restored); code != 0 {
		t.Fatalf("unscramble: code %d\n%s", code, errOut)
	}
	if got := string(readBytes(t, filepath.Join(restored, long))); got != "a file with a very long name" {
		t.Fatalf("rebuilt %q", got)
	}
	if got := shorten("résumé", 2); got != "r" {
		t.Errorf("shorten split a character: %q", got)
	}
}

func TestScrambleBrokenRandomness(t *testing.T) {
	saved := systemRandom
	systemRandom = stuck{}
	defer func() { systemRandom = saved }()
	dir := t.TempDir()
	file := writeFile(t, dir, "taxes.pdf", "1040")
	_, errOut, code := run(t, "", "scramble", file, "--out", dir)
	for _, want := range []string{"stopped: the randomness failed a health test, so openxor didn't finish the shards.",
		"This computer's standard randomness failed a health test: the byte 0x00 came",
		"No shard files were saved, and taxes.pdf is untouched."} {
		if code != 1 || !strings.Contains(flat(errOut), want) {
			t.Errorf("broken randomness: code %d, and the error should say %q\n%s", code, want, errOut)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("shards were saved with broken randomness: %v", entries)
	}
}

func TestScrambleManyShards(t *testing.T) {
	dir := t.TempDir()
	content := randomText(t, 20000)
	file := writeFile(t, dir, "board.pdf", content)
	// 3 of 20 has 1,140 combinations: more than are rebuilt one by one.
	out, errOut, code := run(t, "", "scramble", file, "--shards", "20", "--required", "3", "--out", dir)
	if code != 0 {
		t.Fatalf("scramble: code %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "from shards 1 to 3,") || !strings.Contains(errOut, "other 17 shards agrees with those 3, so any 3 of the 20 rebuild it") {
		t.Errorf("scramble should say how it checked every combination:\n%s", errOut)
	}
	names := outputLines(out)
	if len(names) != 20 {
		t.Fatalf("scramble listed %d shards", len(names))
	}
	restored := makeFolder(t, filepath.Join(dir, "restored"))
	if _, errOut, code := run(t, "", "unscramble", names[19], names[6], names[12], "--out", restored); code != 0 {
		t.Fatalf("unscramble: code %d\n%s", code, errOut)
	}
	if string(readBytes(t, filepath.Join(restored, "board.pdf"))) != content {
		t.Fatal("rebuilt a different file")
	}
}

func TestMenuScramble(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, dir, "taxes.pdf", "pretend this is a tax return")
	writeFile(t, dir, "notes.txt", "not a shard")
	makeFolder(t, filepath.Join(dir, "restored"))
	// With no vault here, the first screen is: generate (1), a vault in
	// another folder (2), scramble (3), unscramble (4), quit (5).
	s := newScript(
		// Scramble (3) a file (1), as 3 shards with any 2 rebuilding it (2),
		// saved in this folder (Enter).
		"3", "1", "taxes.pdf", "2", "",
		// Unscramble (4) a file that isn't a shard, which is refused, as the
		// command refuses it. Then unscramble (4) shards 3 and 1, which are
		// enough, rebuild from those (Enter) when asked for a shard kept
		// unread, and save in restored.
		"4", "notes.txt",
		"4", "taxes.pdf.shard-3-of-3.oxs", "taxes.pdf.shard-1-of-3.oxs", "", "restored",
		// Scramble (3) a typed secret (2) into another number (3) of shards: 4,
		// with a number that's too big, then 3, needed to rebuild it; saved
		// here. Then the secret, typed twice.
		"3", "2", "3", "4", "9", "3", "", "my recovery phrase", "my recovery phrase",
		// Unscramble (4) three shards dragged in together, then, when asked
		// for a shard kept unread, the fourth. Then quit (5).
		"4", "secret.shard-4-of-4.oxs secret.shard-2-of-4.oxs 'secret.shard-1-of-4.oxs'", "secret.shard-3-of-4.oxs", "5",
	)
	out, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, says := range []string{
		"scramble a file or folder into shards (no vault needed)",
		"unscramble: rebuild a file from its shards",
		"Any 2 of the 3 rebuild taxes.pdf.",
		"Keep at least one shard where nobody else can read it, such as with you. Give it to unscramble with " +
			"the others: the check that taxes.pdf wasn't changed rests on it.",
		"If you kept a shard yourself, give that one too: the check that nothing was changed rests on a shard " +
			"that nobody else has read.",
		"openxor: notes.txt isn't an openxor shard",
		"You've given 1 of the 2 shards it takes to rebuild this",
		"You've given enough shards to rebuild this. If you kept a shard yourself and haven't given it yet, give " +
			"it now: the check rests on it. Or press Enter on an empty line to rebuild from these:",
		"Rebuilt taxes.pdf in memory. Which folder should it be saved in",
		"Rebuilt taxes.pdf from 2 shards",
		"Both shards you gave confirm it, each with its own one-time check.",
		"Type a number from 2 to 4",
		"Any 3 of the 4 rebuild your typed secret.",
		"Rebuilt your typed secret from 3 shards:",
		"All 4 shards you gave confirm it, each with its own one-time check.",
	} {
		if !strings.Contains(flat(errOut), says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
	}
	if strings.Contains(errOut, "fingerprint") {
		t.Errorf("the menu talks about a fingerprint, as format 2 did:\n%s", errOut)
	}
	if strings.Count(out, "my recovery phrase") != 1 || strings.Contains(errOut, "my recovery phrase") {
		t.Errorf("the typed secret should be shown once, when it is rebuilt:\nstdout:\n%s\nstderr:\n%s", out, errOut)
	}
	if got := string(readBytes(t, filepath.Join("restored", "taxes.pdf"))); got != "pretend this is a tax return" {
		t.Fatalf("rebuilt %q", got)
	}
	for _, name := range []string{"taxes.pdf.shard-2-of-3.oxs", "secret.shard-3-of-4.oxs"} {
		if _, err := os.Stat(name); err != nil {
			t.Errorf("%s wasn't saved: %v", name, err)
		}
	}
}

func TestMenuUnscrambleMistakes(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	a := scrambleFile(t, writeFile(t, dir, "a.txt", "first"), "--shards", "3", "--required", "2", "--out", dir)
	b := scrambleFile(t, writeFile(t, dir, "b.txt", "second"), "--out", dir)
	// Unscramble (4): a missing file, a shard of a.txt, the same shard of
	// a.txt again, then an empty line to stop with too few. Then unscramble
	// (4) a shard of a.txt and one of b.txt, which is refused: the menu never
	// quietly leaves a shard out. Then unscramble with nothing at all, which
	// goes back, and quit (5).
	s := newScript("4", "nowhere.oxs", a[0], a[0], "", "4", a[0], b[0], "4", "", "5")
	_, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, says := range []string{
		"there's no file at nowhere.oxs",
		"is shard 1 again, which you've already given",
		"this needs 2 shards; you gave 1. It was scrambled into 3 shards",
		"openxor: " + a[0] + " and " + b[0] + " come from different scrambles, so they can't be combined; give shards from one scramble only",
	} {
		if !strings.Contains(errOut, says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
	}
	if strings.Contains(errOut, "✓") {
		t.Errorf("the menu rebuilt something:\n%s", errOut)
	}
}

// TestMenuUnscrambleDamaged checks that the menu asks before leaving out a
// damaged shard, stops if told to, and otherwise goes on as --skip-damaged
// does.
func TestMenuUnscrambleDamaged(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	content := "my will"
	names := scrambleFile(t, writeFile(t, dir, "will.txt", content), "--shards", "3", "--required", "2", "--out", dir)
	b := readBytes(t, names[1])
	b[len(b)/2] ^= 1
	if err := os.WriteFile(names[1], b, 0o600); err != nil {
		t.Fatal(err)
	}
	makeFolder(t, "restored")
	// Unscramble (4) the damaged shard, and stop (2). Then unscramble (4) it
	// again, leave it out and go on (1), give shards 1 and 3, rebuild from
	// those (Enter), and save in restored. Then quit (5).
	s := newScript("4", names[1], "2", "4", names[1], "1", names[0], names[2], "", "restored", "5")
	_, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, says := range []string{
		names[1] + " is damaged: its checksum doesn't match its contents, or it holds values no shard can have. " +
			"openxor won't rebuild while a damaged shard is given, because it might be the shard the check rests on.",
		"1) leave it out and go on: the check then rests on the other shards only",
		"2) stop, and rebuild nothing",
		"Stopped. Nothing was rebuilt.",
		"Left out " + names[1] + ": it is damaged. The check now rests on the other shards only, so trust the " +
			"result only if one of them reached you without anyone else reading it.",
		"Both undamaged shards you gave confirm it, each with its own one-time check.",
	} {
		if !strings.Contains(flat(errOut), says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
	}
	if strings.Count(errOut, "✓ Rebuilt") != 1 || string(readBytes(t, filepath.Join("restored", "will.txt"))) != content {
		t.Fatalf("the menu should rebuild will.txt once:\n%s", errOut)
	}
}

// TestMenuKeepsChangedCopy checks that the menu ignores a file given only if
// it is byte for byte the same as one already given. Here a copy of shard 1
// whose own key was changed has the same header and shard bytes as shard 1,
// so the menu keeps it, and unscramble refuses, because it confirms nothing.
func TestMenuKeepsChangedCopy(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	names := scrambleFile(t, writeFile(t, dir, "will.txt", "my will"), "--shards", "3", "--required", "2", "--out", dir)
	changed := writeFile(t, dir, "copy.oxs", string(readBytes(t, names[0])))
	changeOwnKey(t, changed)
	// Unscramble (4) shard 1, the changed copy of it, then shard 2, and
	// rebuild from those (Enter). Then quit (5).
	s := newScript("4", names[0], changed, names[1], "", "5")
	_, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if strings.Contains(errOut, "again, which you've already given") || strings.Contains(errOut, "✓") {
		t.Errorf("the menu ignored the changed copy, or rebuilt something:\n%s", errOut)
	}
	for _, says := range []string{
		"openxor: no rebuild is confirmed by every shard you gave.",
		fmt.Sprintf("Rebuilt from %s and %s: confirmed by %s and %s, but not by %s.", names[0], names[1], names[0], names[1], changed),
	} {
		if !strings.Contains(flat(errOut), says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
	}
}

// TestMenuAsksForKeptShard checks that the menu doesn't rebuild as soon as it
// has enough shards: someone who gives other people's shards first, one at a
// time, is still asked for the shard they kept, which the check rests on.
// Here shards 2, 3 and 4 of 5 are given first, then shard 1, the kept one.
// The menu goes on asking until an empty line, and every shard given checks
// the rebuild.
func TestMenuAsksForKeptShard(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	names := writeShards(t, dir, shard.Secret{Kind: shard.Text, Content: []byte("my recovery phrase")}, 3, 5)
	// Unscramble (4) shards 2, 3 and 4, one at a time, then shard 1 when
	// asked for a kept shard, then rebuild (Enter). Then quit (5).
	s := newScript("4", names[1], names[2], names[3], names[0], "", "5")
	out, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	ask := "You've given enough shards to rebuild this. If you kept a shard yourself and haven't given it yet, " +
		"give it now: the check rests on it. Or press Enter on an empty line to rebuild from these:"
	if got := strings.Count(flat(errOut), ask); got != 2 {
		t.Errorf("the menu should ask for a kept shard after shard 4 and again after shard 1, not %d times:\n%s", got, errOut)
	}
	for _, says := range []string{
		"You've given 2 of the 3 shards it takes to rebuild this",
		"Rebuilt your typed secret from 3 shards:",
		"All 4 shards you gave confirm it, each with its own one-time check.",
	} {
		if !strings.Contains(flat(errOut), says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
	}
	if strings.Count(out, "my recovery phrase") != 1 {
		t.Errorf("the typed secret should be shown once, when it is rebuilt:\n%s", out)
	}
}

func TestTypedPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, dir, "one.oxs", "")
	writeFile(t, dir, "two words.oxs", "")
	cases := []struct {
		in   string
		want []string
	}{
		{"one.oxs", []string{"one.oxs"}},
		{"two words.oxs", []string{"two words.oxs"}},
		{`one.oxs "two words.oxs"`, []string{"one.oxs", "two words.oxs"}},
		{`'two words.oxs' one.oxs`, []string{"two words.oxs", "one.oxs"}},
		{"one.oxs missing.oxs", []string{"one.oxs missing.oxs"}},
		{"  ", nil},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, struct {
			in   string
			want []string
		}{`two\ words.oxs one.oxs`, []string{"two words.oxs", "one.oxs"}})
	}
	for _, c := range cases {
		if got := typedPaths(c.in); !slices.Equal(got, c.want) {
			t.Errorf("typedPaths(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
