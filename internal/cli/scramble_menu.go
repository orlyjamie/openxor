// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"openxor.com/shard"
)

// scramble scrambles a file, a folder or a typed secret into shards from the
// menu. It asks for each choice, then runs the same code as openxor scramble.
func (m *menu) scramble() error {
	fmt.Fprintln(m.stderr, "\nThis scrambles a file, a folder or a secret you type into shards, to keep in\ndifferent places. It needs no vault. Only enough shards brought back together\nrebuild it.")
	what, err := choose(m.c, m.stderr, "What do you want to scramble?", []string{
		"a file or a folder",
		"a secret you type here, such as a recovery phrase (it won't be shown)",
	})
	if err != nil {
		return err
	}
	path := ""
	if what == 0 {
		typed, err := ask(m.c, m.stderr, "Which file or folder? Type its path, or drag it into this window, then press Enter:\n> ")
		if err != nil {
			return err
		}
		if path = cleanPath(typed); path == "" {
			return errBack
		}
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("there's no file or folder at %s; check the name and the folder it's in", path)
		}
	}
	k, n, err := m.askShardNumbers()
	if err != nil {
		return err
	}
	out, err := m.askFolder("Which folder should the shards be saved in? You can move them afterwards", currentFolder())
	if err != nil {
		return err
	}
	return scrambleJob{path: path, k: k, n: n, outDir: out, menu: m}.run(m.stdin, m.stdout, m.stderr)
}

// shardsWithoutHardware asks, when openxor finds no hardware randomness,
// whether to make the shards of s from the standard randomness alone. It
// returns errBack if not.
func (m *menu) shardsWithoutHardware(s shard.Secret) error {
	text := "openxor found no hardware randomness here that it can use. Shards made from this computer's " +
		"standard randomness alone aren't P = NP-proof: " + seedRisk(secretLabel(s)) + ". To use a USB random " +
		"number generator, quit and run openxor scramble with --rng."
	i, err := choose(m.c, m.stderr, strings.Join(wrap(text, 78), "\n"), []string{
		"make them anyway, labelled \"standard randomness: not P = NP-proof\"",
		"go back",
	})
	if err != nil {
		return err
	}
	if i == 1 {
		return errBack
	}
	return nil
}

// waitForShards asks, when making the need bytes of hardware randomness for
// the shards of s will take wait, whether to wait, to use the standard
// randomness instead, or to make nothing. It returns the randomness to use,
// or errBack.
func (m *menu) waitForShards(s shard.Secret, need int, wait time.Duration, rnd padRandomness) (padRandomness, error) {
	standard := padRandomness{speed: standardSpeed}
	text := fmt.Sprintf("Making P = NP-proof shards of %s takes %s here. This computer's standard randomness "+
		"would take %s, but shards made from it alone aren't P = NP-proof: %s.",
		secretLabel(s), roughly(wait), roughly(standard.makes(uint64(need))), seedRisk(secretLabel(s)))
	i, err := choose(m.c, m.stderr, strings.Join(wrap(text, 78), "\n"), []string{
		"wait " + roughly(wait) + " for P = NP-proof shards",
		"use the standard randomness instead, labelled \"standard randomness: not P = NP-proof\"",
		"cancel, and make nothing",
	})
	switch {
	case err != nil:
		return rnd, err
	case i == 1:
		fmt.Fprintln(m.stderr, "These shards will come from this computer's standard randomness alone, labelled")
		fmt.Fprintln(m.stderr, "\"standard randomness: not P = NP-proof\".")
		return standard, nil
	case i == 2:
		fmt.Fprintf(m.stderr, "Cancelled. No shards were made, and %s.\n", untouched(s))
		return rnd, errBack
	}
	return rnd, nil
}

// askShardNumbers asks how many shards to make and how many of them it should
// take to rebuild what is scrambled.
func (m *menu) askShardNumbers() (int, int, error) {
	i, err := choose(m.c, m.stderr, "How many shards?", []string{
		"2 shards, and both are needed to rebuild it",
		"3 shards, and any 2 rebuild it, so one can be lost",
		"another number",
	})
	switch {
	case err != nil:
		return 0, 0, err
	case i == 0:
		return 2, 2, nil
	case i == 1:
		return 2, 3, nil
	}
	n, err := m.askNumber(fmt.Sprintf("How many shards should openxor make, from 2 to %d", shard.MaxShards), 5, 2, shard.MaxShards)
	if err != nil {
		return 0, 0, err
	}
	k, err := m.askNumber(fmt.Sprintf("How many of the %d should it take to rebuild it, from 2 to %d", n, n), n/2+1, 2, n)
	if err != nil {
		return 0, 0, err
	}
	return k, n, nil
}

// askNumber asks for a whole number from lo to hi, offering def, and asks
// again until it gets one.
func (m *menu) askNumber(prompt string, def, lo, hi int) (int, error) {
	for {
		typed, err := askDefault(m.c, m.stderr, prompt, strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		if v, err := strconv.Atoi(typed); err == nil && v >= lo && v <= hi {
			return v, nil
		}
		fmt.Fprintf(m.stderr, "Type a number from %d to %d, then press Enter.\n", lo, hi)
	}
}

// askFolder asks for a folder that exists, offering def, and asks again until
// it gets one.
func (m *menu) askFolder(prompt, def string) (string, error) {
	for {
		typed, err := askDefault(m.c, m.stderr, prompt, def)
		if err != nil {
			return "", err
		}
		dir := cleanPath(typed)
		if dir == "" {
			continue
		}
		if err := existingFolder(dir); err != nil {
			report(err, m.stderr)
			continue
		}
		return dir, nil
	}
}

// currentFolder returns the folder openxor is running in, or "." if it can't
// tell.
func currentFolder() string {
	if here, err := os.Getwd(); err == nil {
		return here
	}
	return "."
}

// unscramble rebuilds a file, a folder or a typed secret from its shards from
// the menu. It asks for the shards, then runs the same code as openxor
// unscramble, and asks where to save what it rebuilt.
func (m *menu) unscramble() error {
	fmt.Fprintln(m.stderr, "\nThis rebuilds a file, a folder or a typed secret from its shards. It needs no\n"+
		"vault. If you kept a shard yourself, give that one too: the check that\n"+
		"nothing was changed rests on a shard that nobody else has read.")
	files, from, skipDamaged, err := m.askShards()
	if err != nil {
		return err
	}
	// The files hold each shard's own key and checks, which are secret.
	defer func() {
		for _, b := range files {
			clear(b)
		}
	}()
	r, err := rebuildSecret(files, from, skipDamaged, m.stderr)
	if err != nil {
		return err
	}
	defer clear(r.secret.Content)
	out := "."
	if r.secret.Kind != shard.Text {
		prompt := fmt.Sprintf("Rebuilt %s in memory. Which folder should it be saved in", secretLabel(r.secret))
		if out, err = m.askFolder(prompt, currentFolder()); err != nil {
			return err
		}
	}
	return saveRebuilt(r, out, m.stdout, m.stderr)
}

// askShards asks for shard files, one or several at a time, until an empty
// line is typed or it has shards of every number. Once it has enough to
// rebuild what was scrambled, it says so, and asks for a shard the person kept
// themselves, if they haven't given it yet: the check rests on a shard that
// nobody else has read, and the shards given first may all have been through
// other people's hands. It returns the files, their paths, and whether
// damaged ones are to be left out.
//
// It ignores a file only if every byte of it is the same as a file already
// given (white paper section 10): leaving out any other file could leave out
// the shard the check rests on. So it refuses a file that isn't a shard, is in
// another format version, or comes from a different scramble than the first,
// as the command does. For a damaged file it asks whether to go on without it,
// which then works like --skip-damaged.
func (m *menu) askShards() ([][]byte, []string, bool, error) {
	var files [][]byte
	var from []string
	skipDamaged := false
	var first shard.Shard // the first file given that isn't damaged
	firstPath := ""
	numbers := map[int]bool{}
	ok := false
	defer func() {
		if !ok {
			for _, b := range files {
				clear(b)
			}
		}
	}()
	prompt := "Which shards? Type the path of a shard file, or drag one or more into this\nwindow, then press Enter:\n> "
	for {
		typed, err := ask(m.c, m.stderr, prompt)
		if err != nil {
			return nil, nil, false, err
		}
		paths := typedPaths(typed)
		if len(paths) == 0 {
			if len(files) == 0 {
				return nil, nil, false, errBack
			}
			ok = true
			return files, from, skipDamaged, nil
		}
		for _, path := range paths {
			b, err := readShardFile(path)
			if err != nil {
				report(err, m.stderr)
				continue
			}
			// Only the header fields are needed here.
			s, err := shard.Parse(b)
			s.Clear()
			switch {
			case errors.Is(err, shard.ErrDamaged):
				if err := m.leaveOutDamaged(path); err != nil {
					clear(b)
					return nil, nil, false, err
				}
				skipDamaged = true
			case err != nil:
				clear(b)
				return nil, nil, false, explainShard(path, err)
			case firstPath != "" && s.Set != first.Set:
				clear(b)
				return nil, nil, false, friendly{differentScrambles(firstPath, path), nil}
			case sameShard(files, b):
				fmt.Fprintf(m.stderr, "%s is shard %d again, which you've already given.\n", path, s.Number)
				clear(b)
				continue
			default:
				if firstPath == "" {
					first, firstPath = s, path
				}
				numbers[s.Number] = true
			}
			files = append(files, b)
			from = append(from, path)
		}
		switch {
		case firstPath == "":
			continue
		case len(numbers) >= first.Total:
			ok = true
			return files, from, skipDamaged, nil
		case len(numbers) >= first.Required:
			prompt = "You've given enough shards to rebuild this. If you kept a shard yourself and\n" +
				"haven't given it yet, give it now: the check rests on it. Or press Enter on an\n" +
				"empty line to rebuild from these:\n> "
		default:
			prompt = fmt.Sprintf("You've given %d of the %d shards it takes to rebuild this. Give the next one, or\npress Enter on an empty line to stop:\n> ", len(numbers), first.Required)
		}
	}
}

// leaveOutDamaged asks, when the shard file at path is damaged, whether to
// leave it out and go on, as --skip-damaged does. It returns errBack if not.
func (m *menu) leaveOutDamaged(path string) error {
	text := damagedText(path) + ". openxor won't rebuild while a damaged shard is given, because it might be " +
		"the shard the check rests on."
	i, err := choose(m.c, m.stderr, strings.Join(wrap(text, 78), "\n"), []string{
		"leave it out and go on: the check then rests on the other shards only",
		"stop, and rebuild nothing",
	})
	switch {
	case err != nil:
		return err
	case i == 1:
		fmt.Fprintln(m.stderr, "Stopped. Nothing was rebuilt.")
		return errBack
	}
	return nil
}

// sameShard reports whether files already holds a file with exactly the bytes
// of b. Two shard files with the same header and shard bytes can still differ
// in their own key and checks, so only a whole file that is the same counts as
// given twice. The bytes are compared in constant time, because they include
// the own key and checks, which are secret.
func sameShard(files [][]byte, b []byte) bool {
	same := 0
	for _, f := range files {
		same |= subtle.ConstantTimeCompare(f, b)
	}
	return same == 1
}

// typedPaths returns the file paths in a typed or dragged-in line. Dragging
// several files into a terminal window types all their paths on one line,
// with spaces between them, and quotes or backslashes around spaces in names.
func typedPaths(line string) []string {
	whole := cleanPath(line)
	if whole == "" {
		return nil
	}
	if _, err := os.Stat(whole); err == nil {
		return []string{whole}
	}
	var paths []string
	var word strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == '\\' && runtime.GOOS != "windows" && i+1 < len(line):
			i++
			word.WriteByte(line[i])
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				paths = append(paths, expandHome(word.String()))
				word.Reset()
				inWord = false
			}
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		paths = append(paths, expandHome(word.String()))
	}
	// Unless the line is several files that exist, it is one path, and any
	// error should name it as typed.
	if len(paths) < 2 {
		return []string{whole}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return []string{whole}
		}
	}
	return paths
}
