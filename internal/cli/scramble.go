// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"openxor.com/internal/entropy"
	"openxor.com/shard"
)

const scrambleHelp = `Usage: openxor scramble [FILE or FOLDER] [--shards N --required K] [--out DIR]

Turns a file or a folder into shards to keep in different places: two by
default, and both are needed to rebuild it. With --shards and --required, any K
of the N shards rebuild it, and fewer show nothing about it. With no file or
folder, openxor asks you to type a secret, without showing it.

openxor never deletes the original and never overwrites a file. Until it can
use hardware randomness, it makes shards with this computer's standard
randomness, so they are not yet P = NP-proof.

`

const unscrambleHelp = `Usage: openxor unscramble SHARD... [--out DIR]

Rebuilds a file, a folder or a typed secret from enough of its shards, and
checks it against a fingerprint of the original kept inside them. It never
overwrites anything.

`

// maxFileName is the longest file name, in bytes, that every computer openxor
// runs on accepts.
const maxFileName = 255

// cmdScramble turns a file, a folder or a typed secret into shard files.
func cmdScramble(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := newFlags("scramble", stderr)
	total := flags.Int("shards", 2, "how many shards to make, from 2 to 255")
	required := flags.Int("required", 0, "how many of the shards it takes to rebuild it; needed with --shards")
	outDir := flags.String("out", ".", "the folder to save the shards in")
	flags.Usage = func() {
		fmt.Fprint(stderr, scrambleHelp)
		flags.PrintDefaults()
	}
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return err
	}
	k, n, err := shardNumbers(flags, *required, *total)
	if err != nil {
		return err
	}
	if len(paths) > 1 {
		return usageError{"scramble one file or folder at a time; to keep several files together, put them in a folder first"}
	}
	if len(paths) == 0 && consoleFor(stdin) == nil {
		return usageError{"name the file or folder to scramble, or run openxor scramble in a terminal to type a secret"}
	}
	path := ""
	if len(paths) == 1 {
		path = paths[0]
	}
	return scrambleTo(path, k, n, *outDir, stdin, stdout, stderr)
}

// scrambleTo scrambles the file or folder at path into n shards, any k of
// which rebuild it, and saves them in outDir. With no path, it asks for a
// secret at the terminal instead. openxor scramble and the menu both use it.
func scrambleTo(path string, k, n int, outDir string, stdin io.Reader, stdout, stderr io.Writer) error {
	if err := existingFolder(outDir); err != nil {
		return err
	}
	var secret shard.Secret
	var skipped []string
	base := "secret"
	if path != "" {
		var err error
		if secret, skipped, err = readToScramble(path); err != nil {
			return err
		}
		base = secret.Name
	}
	defer func() { clear(secret.Content) }()
	names, err := shardNames(outDir, base, n)
	if err != nil {
		return err
	}
	if path == "" {
		text, err := typeSecret(stdin, stderr)
		if err != nil {
			return err
		}
		secret = shard.Secret{Kind: shard.Text, Content: text}
	}
	for _, s := range skipped {
		fmt.Fprintf(stderr, "Left out %s: it is a link or something else that isn't an ordinary file or folder.\n", s)
	}

	fmt.Fprintf(stderr, "Scrambling %s into %d shards…\n", secretLabel(secret), n)
	shards, err := shard.Scramble(secret, k, n, entropy.NewReader(systemRandom))
	switch {
	case errors.Is(err, entropy.ErrHealth):
		return friendly{"this computer's standard randomness failed a health test, so openxor stopped before saving any shards. Run openxor selftest to check it again", err}
	case errors.Is(err, shard.ErrCheck):
		return friendly{"openxor checked the new shards before saving them, and they didn't rebuild the original. That means a bug or faulty memory, so nothing was saved", err}
	case err != nil:
		return err
	}
	defer func() {
		for _, s := range shards {
			clear(s.Data)
		}
	}()
	if err := saveShards(names, shards); err != nil {
		return err
	}
	size := shard.HeaderSize + len(shards[0].Data) + shard.SumSize
	fmt.Fprintf(stderr, "✓ Saved %d shards of %s each:\n", n, humanSize(uint64(size)))
	for _, name := range names {
		fmt.Fprintln(stdout, name)
	}
	printScrambled(stderr, secret, k, n, names)
	return nil
}

// printScrambled says what scramble made, how it was checked, and what to do next.
func printScrambled(stderr io.Writer, s shard.Secret, k, n int, names []string) {
	what := secretLabel(s)
	switch {
	case k == n && k == 2:
		fmt.Fprintf(stderr, "  Both are needed to rebuild %s.\n", what)
		fmt.Fprintln(stderr, "  One shard on its own shows nothing about it.")
	case k == n:
		fmt.Fprintf(stderr, "  All %d are needed to rebuild %s.\n", n, what)
		fmt.Fprintln(stderr, "  Fewer show nothing about it.")
	case k == 2:
		fmt.Fprintf(stderr, "  Any 2 of the %d rebuild %s.\n", n, what)
		fmt.Fprintln(stderr, "  One shard on its own shows nothing about it.")
	default:
		fmt.Fprintf(stderr, "  Any %d of the %d rebuild %s.\n", k, n, what)
		fmt.Fprintf(stderr, "  Fewer than %d show nothing about it.\n", k)
	}
	fmt.Fprintln(stderr, "  Randomness: this computer's standard generator, so these shards are not yet")
	fmt.Fprintln(stderr, "  P = NP-proof.")

	checks, every := shard.Checks(k, n)
	switch {
	case !every:
		fmt.Fprintf(stderr, "  Before saving, openxor rebuilt %s in memory from shards 1 to %d,\n", what, k)
		fmt.Fprintln(stderr, "  and it matched the original exactly. It also checked that each of the")
		fmt.Fprintf(stderr, "  other %d shards agrees with those %d, so any %d of the %d rebuild it.\n", n-k, k, k, n)
	case checks == 1:
		fmt.Fprintf(stderr, "  Before saving, openxor rebuilt %s in memory from the %d shards,\n", what, n)
		fmt.Fprintln(stderr, "  and it matched the original exactly.")
	default:
		fmt.Fprintf(stderr, "  Before saving, openxor rebuilt %s in memory from every\n", what)
		fmt.Fprintf(stderr, "  combination of %d shards (%d combinations), and every one matched the\n", k, checks)
		fmt.Fprintln(stderr, "  original exactly.")
	}
	fmt.Fprintln(stderr, "  Then it read each saved shard back to check it.")

	fmt.Fprintln(stderr)
	fmt.Fprintln(stderr, "Next:")
	fmt.Fprintln(stderr, "  1. Keep each shard in a different place, for example one on a USB stick in a")
	fmt.Fprintln(stderr, "     drawer and one in your cloud storage. Never keep two shards in the same")
	fmt.Fprintln(stderr, "     folder or the same cloud account.")
	if s.Kind == shard.Text {
		fmt.Fprintln(stderr, "  2. openxor kept no other copy of your typed secret. If it is written down or")
		fmt.Fprintln(stderr, "     saved anywhere else, destroy those copies once the shards are stored.")
	} else {
		fmt.Fprintf(stderr, "  2. openxor did NOT delete %s.\n", what)
		fmt.Fprintln(stderr, "     Once the shards are stored, delete it yourself, and remember the copies")
		fmt.Fprintln(stderr, "     in backups, the trash and cloud sync.")
	}
	if k == n {
		fmt.Fprintln(stderr, "  3. There is no password or other way back in: if any shard is lost,")
	} else {
		fmt.Fprintf(stderr, "  3. There is no password or other way back in: if fewer than %d shards survive,\n", k)
	}
	fmt.Fprintf(stderr, "     %s is gone for good.\n", what)
	fmt.Fprintln(stderr, "     That is by design: a password is too short to protect it against")
	fmt.Fprintln(stderr, "     unlimited computing (white paper section 10).")
	bases := make([]string, k)
	for i := range bases {
		bases[i] = filepath.Base(names[i])
	}
	switch {
	case k == n && n == 2:
		fmt.Fprintf(stderr, "  4. To rebuild %s, bring both shards together and run:\n", what)
	case k == n:
		fmt.Fprintf(stderr, "  4. To rebuild %s, bring all %d shards together and run:\n", what, n)
	default:
		fmt.Fprintf(stderr, "  4. To rebuild %s, bring any %d of the shards together and run:\n", what, k)
	}
	fmt.Fprintf(stderr, "       openxor unscramble %s\n", strings.Join(bases, " "))
	fmt.Fprintln(stderr, `     or run openxor on its own and choose "unscramble".`)
	if s.Kind == shard.Text {
		fmt.Fprintln(stderr, "     You can rename the shard files.")
	} else {
		fmt.Fprintln(stderr, "     You can rename the shard files; the original name is kept inside them.")
	}
}

// secretLabel is how messages refer to what was scrambled.
func secretLabel(s shard.Secret) string {
	switch s.Kind {
	case shard.Folder:
		return "the folder " + s.Name
	case shard.Text:
		return "your typed secret"
	}
	return s.Name
}

// parseInterleaved parses flags that may come before, between or after the
// other arguments, as in "openxor scramble taxes.pdf --shards 3 --required 2",
// and returns the other arguments. Everything after "--" is an argument.
func parseInterleaved(flags *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		left := flags.Args()
		used := len(args) - len(left)
		if used > 0 && args[used-1] == "--" {
			return append(rest, left...), nil
		}
		if len(left) == 0 {
			return rest, nil
		}
		rest = append(rest, left[0])
		args = left[1:]
	}
}

// shardNumbers checks --required and --shards. With neither, it is 2 shards
// with both required.
func shardNumbers(flags *flag.FlagSet, required, total int) (int, int, error) {
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case total < 2:
		return 0, 0, usageError{"--shards must be at least 2"}
	case total > shard.MaxShards:
		return 0, 0, usageError{fmt.Sprintf("--shards can be at most %d", shard.MaxShards)}
	case !given["required"] && total == 2:
		return 2, 2, nil
	case !given["required"]:
		suggest := total/2 + 1
		return 0, 0, usageError{fmt.Sprintf("say how many of the %d shards it should take to rebuild it, for example --shards %d --required %d", total, total, suggest)}
	case required < 2:
		return 0, 0, usageError{"--required must be at least 2: with 1, every shard would be a complete copy that anyone could read"}
	case required > total:
		return 0, 0, usageError{fmt.Sprintf("--required %d is more than the %d shards being made; use --shards to make more", required, total)}
	}
	return required, total, nil
}

// existingFolder returns a plain error unless dir is a folder that exists.
func existingFolder(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("the folder %s doesn't exist", dir)
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s isn't a folder", dir)
	}
	return nil
}

// shardNames returns the file names of n shards of base in dir, such as
// taxes.pdf.shard-1-of-3.oxs. A very long base is shortened so that each name
// fits in a file name; the full name is kept inside the shards. It refuses if
// any of them already exists: openxor never overwrites a shard.
func shardNames(dir, base string, n int) ([]string, error) {
	names := make([]string, n)
	for i := range names {
		suffix := fmt.Sprintf(".shard-%d-of-%d.oxs", i+1, n)
		names[i] = filepath.Join(dir, shorten(base, maxFileName-len(suffix))+suffix)
		if _, err := os.Lstat(names[i]); err == nil {
			return nil, fmt.Errorf("%s already exists, and openxor never overwrites a shard; move it, or save the shards in another folder", names[i])
		}
	}
	return names, nil
}

// shorten returns s cut to at most n bytes, without splitting a character.
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// typeSecret asks for a secret at the terminal twice, without showing it.
func typeSecret(stdin io.Reader, stderr io.Writer) ([]byte, error) {
	for {
		a, err := readSecret("", "Type the secret to scramble (it won't be shown): ", stdin, stderr)
		if err != nil {
			return nil, err
		}
		b, err := readSecret("", "Type it again, to check: ", stdin, stderr)
		if err != nil {
			clear(a)
			return nil, err
		}
		same := bytes.Equal(a, b)
		clear(b)
		if same {
			return a, nil
		}
		clear(a)
		fmt.Fprintln(stderr, "Those didn't match. Try again.")
	}
}

// readToScramble reads the file or folder at path. A folder is packed into one
// tar archive; anything in it that isn't an ordinary file or folder, such as a
// link, is left out and listed in the second result.
func readToScramble(path string) (shard.Secret, []string, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return shard.Secret{}, nil, fmt.Errorf("there's no file or folder at %s; check the name and the folder it's in", path)
	}
	if err != nil {
		return shard.Secret{}, nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return shard.Secret{}, nil, err
	}
	name := filepath.Base(abs)
	if !shard.ValidName(name) {
		return shard.Secret{}, nil, fmt.Errorf("openxor can't keep the name %q inside the shards; rename it first. A name can be up to %d bytes and can't contain control characters or backslashes", name, shard.MaxNameLen)
	}
	switch {
	case info.Mode().IsRegular():
		data, err := os.ReadFile(path)
		if err != nil {
			return shard.Secret{}, nil, err
		}
		return shard.Secret{Kind: shard.File, Name: name, Content: data}, nil, nil
	case info.IsDir():
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return shard.Secret{}, nil, err
		}
		archive, skipped, err := packFolder(resolved)
		if err != nil {
			return shard.Secret{}, nil, err
		}
		return shard.Secret{Kind: shard.Folder, Name: name, Content: archive}, skipped, nil
	}
	return shard.Secret{}, nil, fmt.Errorf("%s isn't a file or a folder", path)
}

// packFolder packs the folder at root into a tar archive in memory. It keeps
// ordinary files and folders, with no owner names and no permissions other
// than whether a file can be run. Anything else, such as a link, is left out
// and its path is listed in the second result.
func packFolder(root string) ([]byte, []string, error) {
	var buf bytes.Buffer
	var skipped []string
	tw := tar.NewWriter(&buf)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !archiveNameOK(name) || reachesOutside(name) {
			return fmt.Errorf("openxor can't keep the name %q inside the shards; rename it first", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: name, Mode: 0o600, ModTime: info.ModTime().Truncate(time.Second)}
		switch {
		case d.IsDir():
			hdr.Typeflag = tar.TypeDir
			hdr.Name += "/"
			hdr.Mode = 0o700
			return tw.WriteHeader(hdr)
		case info.Mode().IsRegular():
			hdr.Typeflag = tar.TypeReg
			hdr.Size = info.Size()
			if info.Mode().Perm()&0o111 != 0 {
				hdr.Mode = 0o700
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			return err
		}
		skipped = append(skipped, rel)
		return nil
	})
	if err == nil {
		err = tw.Close()
	}
	if err != nil {
		clear(buf.Bytes())
		return nil, nil, err
	}
	return buf.Bytes(), skipped, nil
}

// archiveNameOK reports whether name, a slash-separated path inside a folder
// archive, is safe: not empty, not starting with a slash, without empty, "."
// or ".." parts, and valid UTF-8 without control characters.
func archiveNameOK(name string) bool {
	if !fs.ValidPath(name) || name == "." || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// reachesOutside reports whether name, a path from a folder archive, starts
// with a slash or has a ".." part, counting either kind of slash.
func reachesOutside(name string) bool {
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return true
	}
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' })
	for _, part := range parts {
		if part == ".." {
			return true
		}
	}
	return false
}

// localFileName returns name, one part of a path, in a form this computer
// accepts. Only Windows needs changes: characters it doesn't allow in names
// become "_", a name ending in a dot or a space gets "_" after it, and a name
// Windows keeps for devices, such as CON or NUL, gets "_" in front.
func localFileName(name string) string {
	if runtime.GOOS != "windows" {
		return name
	}
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, name)
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		name += "_"
	}
	if !filepath.IsLocal(name) {
		name = "_" + name
	}
	return name
}

// writeNewSynced writes data to a new file at path, refusing to overwrite
// anything, and waits until the data has reached the drive. If anything fails,
// it removes the file again.
func writeNewSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists, and openxor never overwrites anything; move it, or choose another folder to save in", path)
		}
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// saveShards writes each shard to its file, then reads the file back and
// checks it holds exactly what was written. If anything fails, it removes the
// shard files it made.
func saveShards(names []string, shards []shard.Shard) error {
	var made []string
	ok := false
	defer func() {
		if !ok {
			for _, name := range made {
				os.Remove(name)
			}
		}
	}()
	for i, s := range shards {
		b, err := s.MarshalBinary()
		if err != nil {
			return err
		}
		err = writeNewSynced(names[i], b)
		if err != nil {
			clear(b)
			return err
		}
		made = append(made, names[i])
		back, err := os.ReadFile(names[i])
		same := err == nil && bytes.Equal(back, b)
		clear(b)
		clear(back)
		if err != nil {
			return err
		}
		if !same {
			return fmt.Errorf("%s didn't read back the same as what was written, so the drive may be failing; openxor removed the shards it had saved", names[i])
		}
	}
	ok = true
	return nil
}

// cmdUnscramble rebuilds a file, a folder or a typed secret from shard files.
func cmdUnscramble(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := newFlags("unscramble", stderr)
	outDir := flags.String("out", ".", "the folder to save the rebuilt file or folder in")
	flags.Usage = func() {
		fmt.Fprint(stderr, unscrambleHelp)
		flags.PrintDefaults()
	}
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return usageError{"name the shard files to rebuild from, for example: openxor unscramble taxes.pdf.shard-1-of-2.oxs taxes.pdf.shard-2-of-2.oxs"}
	}
	if err := existingFolder(*outDir); err != nil {
		return err
	}

	var shards []shard.Shard
	var from []string
	damaged := 0
	for _, path := range paths {
		s, err := readShard(path)
		if errors.Is(err, shard.ErrDamaged) {
			fmt.Fprintf(stderr, "%s.\n", err)
			damaged++
			continue
		}
		if err != nil {
			return err
		}
		shards = append(shards, s)
		from = append(from, path)
	}
	secret, err := rebuildSecret(shards, from, damaged, stderr)
	if err != nil {
		return err
	}
	defer clear(secret.Content)
	return saveRebuilt(secret, shards[0].Required, *outDir, stdout, stderr)
}

// readShard reads the shard file at path. Its errors say in plain words what
// is wrong; for a damaged shard the error wraps shard.ErrDamaged.
func readShard(path string) (shard.Shard, error) {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return shard.Shard{}, fmt.Errorf("%s is a folder, not a shard; give the shard files inside it instead", path)
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return shard.Shard{}, fmt.Errorf("there's no file at %s; check the name and the folder it's in", path)
	}
	if err != nil {
		return shard.Shard{}, err
	}
	s, err := shard.Parse(b)
	switch {
	case errors.Is(err, shard.ErrDamaged):
		return shard.Shard{}, friendly{fmt.Sprintf("%s is damaged: its checksum doesn't match its contents, so openxor is leaving it out", path), err}
	case errors.Is(err, shard.ErrNotShard):
		return shard.Shard{}, friendly{fmt.Sprintf("%s isn't an openxor shard", path), err}
	case errors.Is(err, shard.ErrVersion):
		return shard.Shard{}, friendly{fmt.Sprintf("%s was made by a different version of openxor; use the latest openxor to unscramble it", path), err}
	}
	return s, err
}

// rebuildSecret rebuilds what was scrambled from shards, which were read from
// the files in from. damaged is how many more were left out because they were
// damaged. It says which shards, if any, don't fit with the others and were
// left out too.
func rebuildSecret(shards []shard.Shard, from []string, damaged int, stderr io.Writer) (shard.Secret, error) {
	if len(shards) == 0 && damaged > 0 {
		return shard.Secret{}, errors.New("every shard you gave is damaged, so there is nothing to rebuild from")
	}
	secret, misfits, err := shard.Unscramble(shards)
	if err != nil {
		return shard.Secret{}, unscrambleError(err, shards, from, damaged)
	}
	for _, i := range misfits {
		fmt.Fprintf(stderr, "%s doesn't fit with the other shards, so it was changed after it was made. openxor rebuilt without it.\n", from[i])
	}
	return secret, nil
}

// saveRebuilt saves a rebuilt file or folder in outDir, or shows a typed
// secret, and says what it did. used is how many shards it took.
func saveRebuilt(secret shard.Secret, used int, outDir string, stdout, stderr io.Writer) error {
	switch secret.Kind {
	case shard.Text:
		fmt.Fprintf(stderr, "✓ Rebuilt your typed secret from %d shards. It matches the fingerprint kept inside them:\n", used)
		fmt.Fprintln(stdout, string(secret.Content))
		return nil
	case shard.File:
		path, err := restoreFile(outDir, secret)
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "✓ Rebuilt %s from %d shards and saved it as %s.\n", secret.Name, used, path)
		if local := filepath.Base(path); local != secret.Name {
			fmt.Fprintf(stderr, "  Its original name, %s, can't be used on this computer, so it is called %s.\n", secret.Name, local)
		}
	case shard.Folder:
		path, files, renamed, err := restoreFolder(outDir, secret)
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "✓ Rebuilt the folder %s (%s) from %d shards and saved it as %s.\n", secret.Name, numberOf(files, "file"), used, path)
		if local := filepath.Base(path); local != secret.Name {
			fmt.Fprintf(stderr, "  Its original name, %s, can't be used on this computer, so it is called %s.\n", secret.Name, local)
		}
		for _, r := range renamed {
			fmt.Fprintf(stderr, "  %s couldn't be used as a name on this computer, so it is now %s.\n", r[0], r[1])
		}
	}
	fmt.Fprintln(stderr, "  It matches the fingerprint of the original kept inside the shards, so it is")
	fmt.Fprintln(stderr, "  exactly what was scrambled. The shards are unchanged.")
	return nil
}

// numberOf returns "1 file", "2 files" and so on.
func numberOf(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

// unscrambleError explains why the shards given can't be combined, naming the
// shard files involved.
func unscrambleError(err error, shards []shard.Shard, from []string, damaged int) error {
	var few *shard.TooFewError
	var mixed *shard.MixedError
	var conflict *shard.ConflictError
	switch {
	case errors.As(err, &few):
		repeats := len(shards) - few.Given
		msg := fmt.Sprintf("this needs %d shards; you gave %d", few.Required, few.Given)
		if damaged > 0 || repeats > 0 {
			msg += " that can be used"
		}
		msg += fmt.Sprintf(". It was scrambled into %d shards, and any %d of them rebuild it", few.Total, few.Required)
		if repeats > 0 {
			msg += ". The same shard given twice counts once"
		}
		return friendly{msg, err}
	case errors.As(err, &mixed):
		return friendly{fmt.Sprintf("%s and %s come from different scrambles, so they can't be combined; give shards from one scramble only", from[mixed.First], from[mixed.Other]), err}
	case errors.As(err, &conflict):
		a, b := shards[conflict.First], shards[conflict.Other]
		if a.Number == b.Number {
			return friendly{fmt.Sprintf("%s and %s are both shard %d of the same scramble, but they aren't identical, so at least one of them was changed after it was made; try again without one of them", from[conflict.First], from[conflict.Other], a.Number), err}
		}
		return friendly{fmt.Sprintf("%s and %s say they come from the same scramble but disagree about how it was made, so at least one of them was changed after it was made; try again without one of them", from[conflict.First], from[conflict.Other]), err}
	case errors.Is(err, shard.ErrMismatch):
		return friendly{"these shards don't fit together: at least one of them was changed after it was made, so openxor can't rebuild the original. If you have other shards from the same scramble, try those", err}
	case errors.Is(err, shard.ErrFormat):
		return friendly{"these shards fit together, but what they hold isn't in openxor's format, so openxor won't restore it", err}
	}
	return err
}

// restoreFile saves a rebuilt file in dir under its original name, refusing
// to overwrite anything.
func restoreFile(dir string, s shard.Secret) (string, error) {
	path := filepath.Join(dir, localFileName(s.Name))
	if err := writeNewSynced(path, s.Content); err != nil {
		return "", err
	}
	return path, nil
}

// folderEntry is one checked file or folder from a folder archive: where to
// write it inside the restored folder, in this computer's form, and what to
// write there.
type folderEntry struct {
	path  string
	dir   bool
	mode  os.FileMode
	mtime time.Time
	data  []byte
}

// readFolder checks every entry of a folder archive before anything is
// written. It refuses links, devices and anything else that isn't an ordinary
// file or folder, and any path that starts with a slash, has a ".." part or is
// otherwise unsafe. On Windows it changes names Windows can't use, and returns
// each change as {old, new}.
func readFolder(archive []byte) ([]folderEntry, [][2]string, error) {
	var entries []folderEntry
	var renamed [][2]string
	seen := map[string]bool{}
	unreadable := errors.New("the folder inside these shards isn't a readable archive, so openxor won't restore it")
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, renamed, nil
		}
		if errors.Is(err, tar.ErrInsecurePath) {
			// Go can flag unsafe names itself; the checks below are stricter.
			err = nil
		}
		if err != nil {
			return nil, nil, unreadable
		}
		isDir := hdr.Typeflag == tar.TypeDir
		name := hdr.Name
		if isDir {
			name = strings.TrimSuffix(name, "/")
		}
		switch {
		case !isDir && hdr.Typeflag != tar.TypeReg:
			return nil, nil, fmt.Errorf("the folder inside these shards holds %q, which is a link, a device or something else that isn't an ordinary file or folder; openxor refuses to restore it", hdr.Name)
		case reachesOutside(name):
			return nil, nil, fmt.Errorf("the folder inside these shards holds the path %q, which would reach outside the folder; openxor refuses to restore it", hdr.Name)
		case !archiveNameOK(name):
			return nil, nil, fmt.Errorf("the folder inside these shards holds the unsafe name %q; openxor refuses to restore it", hdr.Name)
		}
		parts := strings.Split(name, "/")
		for i, part := range parts {
			parts[i] = localFileName(part)
		}
		path := filepath.Join(parts...)
		if !filepath.IsLocal(path) {
			return nil, nil, fmt.Errorf("the folder inside these shards holds the unsafe name %q; openxor refuses to restore it", hdr.Name)
		}
		if seen[path] {
			return nil, nil, fmt.Errorf("the folder inside these shards holds %q twice; openxor refuses to restore it", hdr.Name)
		}
		seen[path] = true
		if local := filepath.ToSlash(path); local != name {
			renamed = append(renamed, [2]string{name, local})
		}
		e := folderEntry{path: path, dir: isDir, mode: 0o600, mtime: hdr.ModTime}
		if hdr.Mode&0o111 != 0 {
			e.mode = 0o700
		}
		if !isDir {
			if e.data, err = io.ReadAll(tr); err != nil {
				return nil, nil, unreadable
			}
		}
		entries = append(entries, e)
	}
}

// writeFolder writes checked entries into the folder top, which must be new
// and empty. Every file and folder is created through an os.Root, which
// refuses to follow anything out of top.
func writeFolder(top string, entries []folderEntry) error {
	root, err := os.OpenRoot(top)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, e := range entries {
		if e.dir {
			if err := root.MkdirAll(e.path, 0o700); err != nil {
				return err
			}
			continue
		}
		if parent := filepath.Dir(e.path); parent != "." {
			if err := root.MkdirAll(parent, 0o700); err != nil {
				return err
			}
		}
		f, err := root.OpenFile(e.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, e.mode)
		if err != nil {
			return err
		}
		_, err = f.Write(e.data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		// Restoring the modification time is a courtesy; a failure doesn't matter.
		_ = root.Chtimes(e.path, e.mtime, e.mtime)
	}
	return nil
}

// restoreFolder checks a rebuilt folder archive, then restores it as a new
// folder in dir. If writing fails part way, it removes what it wrote.
func restoreFolder(dir string, s shard.Secret) (string, int, [][2]string, error) {
	entries, renamed, err := readFolder(s.Content)
	if err != nil {
		return "", 0, nil, err
	}
	defer func() {
		for _, e := range entries {
			clear(e.data)
		}
	}()
	top := filepath.Join(dir, localFileName(s.Name))
	if err := os.Mkdir(top, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", 0, nil, fmt.Errorf("%s already exists, and openxor never overwrites anything; move it, or choose another folder to save in", top)
		}
		return "", 0, nil, err
	}
	if err := writeFolder(top, entries); err != nil {
		os.RemoveAll(top)
		return "", 0, nil, fmt.Errorf("couldn't restore the folder, so openxor removed what it had written: %w", err)
	}
	files := 0
	for _, e := range entries {
		if !e.dir {
			files++
		}
	}
	return top, files, renamed, nil
}
