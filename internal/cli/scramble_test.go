// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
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

	// A damaged shard is left out, and the spare covers for it.
	b := readBytes(t, names[1])
	b[len(b)/2] ^= 1
	if err := os.WriteFile(names[1], b, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := makeFolder(t, filepath.Join(dir, "with-damage"))
	_, errOut, code := run(t, "", "unscramble", names[0], names[1], names[2], "--out", restored)
	if code != 0 || !strings.Contains(errOut, "is damaged") || string(readBytes(t, filepath.Join(restored, "will.pdf"))) != content {
		t.Fatalf("damaged shard with a spare: code %d, %s", code, errOut)
	}
	// Without the spare there aren't enough.
	_, errOut, code = run(t, "", "unscramble", names[0], names[1], "--out", restored)
	if code != 1 || !strings.Contains(errOut, "this needs 2 shards; you gave 1 that can be used") || !strings.Contains(errOut, "scrambled into 3 shards, and any 2 of them rebuild it") {
		t.Fatalf("damaged shard without a spare: code %d, %s", code, errOut)
	}
	t.Logf("unscramble with a damaged shard and no spare printed:\n%s", errOut)
}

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
	if code != 1 || !strings.Contains(errOut, "don't fit together") {
		t.Fatalf("two shards, one changed: code %d, %s", code, errOut)
	}
	// openxor rebuilt from the other two, so it says only that shard 2 doesn't
	// fit with them, and that the fingerprint doesn't prove nobody changed it.
	_, errOut, code = run(t, "", "unscramble", names[1], names[0], names[2], "--out", restored)
	if code != 0 || !strings.Contains(errOut, names[1]+" doesn't fit with the shards openxor rebuilt from, so either it or one of those was changed.") ||
		!strings.Contains(errOut, "It matches the fingerprint kept inside the shards, so they fit together.") ||
		!strings.Contains(errOut, "That doesn't prove nobody holding shards changed it (white paper section 10).") {
		t.Fatalf("three shards, one changed: code %d, %s", code, errOut)
	}
	if strings.Contains(errOut, "exactly what was scrambled") || strings.Contains(errOut, "unchanged") {
		t.Errorf("unscramble claims more than the fingerprint shows:\n%s", errOut)
	}
	if string(readBytes(t, filepath.Join(restored, "keys.txt"))) != content {
		t.Fatal("rebuilt a different file")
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
	if code != 0 || strings.TrimSpace(out) != "correct horse battery staple" || !strings.Contains(errOut, "typed secret") ||
		!strings.Contains(errOut, "That doesn't prove nobody holding shards changed it (white paper section 10).") {
		t.Fatalf("unscramble: code %d, %q, %s", code, out, errOut)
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
	if _, errOut, code := run(t, "", "scramble", "-h"); code != 0 || !strings.Contains(errOut, "type a secret") {
		t.Fatalf("scramble -h: code %d, %s", code, errOut)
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
		// Unscramble (4): a file that isn't a shard, then shards 3 and 1, then
		// save in restored.
		"4", "notes.txt", "taxes.pdf.shard-3-of-3.oxs", "taxes.pdf.shard-1-of-3.oxs", "restored",
		// Scramble (3) a typed secret (2) into another number (3) of shards: 4,
		// with a number that's too big, then 3, needed to rebuild it; saved
		// here. Then the secret, typed twice.
		"3", "2", "3", "4", "9", "3", "", "my recovery phrase", "my recovery phrase",
		// Unscramble (4) three shards dragged in together, then quit (5).
		"4", "secret.shard-4-of-4.oxs secret.shard-2-of-4.oxs 'secret.shard-1-of-4.oxs'", "5",
	)
	out, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, says := range []string{
		"scramble a file or folder into shards (no vault needed)",
		"unscramble: rebuild a file from its shards",
		"Any 2 of the 3 rebuild taxes.pdf.",
		"notes.txt isn't an openxor shard",
		"You've given 1 of the 2 shards it takes to rebuild this",
		"Rebuilt taxes.pdf in memory. Which folder should it be saved in",
		"Rebuilt taxes.pdf from 2 shards",
		"Type a number from 2 to 4",
		"Any 3 of the 4 rebuild your typed secret.",
		"Rebuilt your typed secret from 3 shards:",
		"It matches the fingerprint kept inside the shards, so they fit together.",
		"That doesn't prove nobody holding shards changed it (white paper section 10).",
	} {
		if !strings.Contains(errOut, says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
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
	// Unscramble (4): a missing file, a shard of a.txt, a shard of b.txt,
	// the same shard of a.txt again, then an empty line to stop with too few.
	// Then unscramble with nothing at all, which goes back, and quit (5).
	s := newScript("4", "nowhere.oxs", a[0], b[0], a[0], "", "4", "", "5")
	_, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	for _, says := range []string{
		"there's no file at nowhere.oxs",
		"comes from a different scramble than",
		"is shard 1 again, which you've already given",
		"this needs 2 shards; you gave 1. It was scrambled into 3 shards",
	} {
		if !strings.Contains(errOut, says) {
			t.Errorf("the menu should say %q:\n%s", says, errOut)
		}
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
