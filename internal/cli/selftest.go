// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"openxor.com/internal/entropy"
	"openxor.com/internal/hwrand"
	"openxor.com/internal/vectors"
	"openxor.com/internal/words"
	"openxor.com/mac"
	"openxor.com/message"
	"openxor.com/vault"
)

// systemRandom is the computer's standard randomness. openxor generate makes
// pads from it through the health tests, and selftest checks it with the same
// tests. Tests replace it.
var systemRandom io.Reader = rand.Reader

// freeMemory reports how much memory is free and how much the computer has,
// in bytes, with 0 for a figure it can't find. Tests replace it.
var freeMemory = memory

// slowUnlock is the longest one unlock should take (white paper section 6.4).
// Tests replace it.
var slowUnlock = 5 * time.Second

// healthBytes is how much of the computer's randomness selftest checks.
const healthBytes = 8 << 20

// result is the outcome of one selftest check, in words.
type result struct {
	ok   bool
	text string
}

func passf(format string, a ...any) result {
	return result{true, fmt.Sprintf(format, a...)}
}

func failf(format string, a ...any) result {
	return result{false, fmt.Sprintf(format, a...)}
}

// cmdSelftest checks that openxor works on this computer and prints a
// checklist. It returns an error, so openxor exits with 1, if any check fails.
func cmdSelftest(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("selftest", stderr)
	harder := fs.Bool("harder", false, "time unlocking with the --harder settings instead of the standard ones")
	device := fs.String("rng", "", "also check the USB random number generator at this path, such as /dev/ttyACM0 or COM3")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{fmt.Sprintf("selftest doesn't take %q; its options are --harder and --rng", fs.Arg(0))}
	}
	checks := []struct {
		name string
		run  func() result
	}{
		{"Known results", knownResults},
		{"Messages", roundTrip},
		{"Vaults", vaultRoundTrip},
		{"Randomness", randomness},
		{"Hardware randomness", func() result { return hardwareRandomness(*device) }},
		{"Unlocking", func() result { return unlocking(*harder) }},
	}

	fmt.Fprintln(stdout, "Checking openxor on this computer. This takes a few seconds.")
	fmt.Fprintln(stdout)
	failed := 0
	for _, c := range checks {
		r := c.run()
		mark := "✓"
		if !r.ok {
			mark = "✗"
			failed++
		}
		for i, line := range wrap(c.name+": "+r.text, 76) {
			if i == 0 {
				fmt.Fprintf(stdout, "%s %s\n", mark, line)
			} else {
				fmt.Fprintf(stdout, "  %s\n", line)
			}
		}
	}
	fmt.Fprintln(stdout)
	if failed > 0 {
		return fmt.Errorf("%d of %d checks failed", failed, len(checks))
	}
	fmt.Fprintf(stdout, "All %d checks passed.\n", len(checks))
	return nil
}

// wrap breaks text into lines of at most width characters, at spaces, and
// keeps the line breaks it already has. It never breaks a line inside
// "P = NP".
func wrap(text string, width int) []string {
	var lines []string
	for _, para := range strings.Split(text, "\n") {
		line := ""
		for _, word := range wordsOf(para) {
			switch {
			case line == "":
				line = word
			case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width:
				lines = append(lines, line)
				line = word
			default:
				line += " " + word
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// wordsOf splits text at spaces, but keeps "P = NP" and what follows it,
// such as "P = NP-proof", together as one word.
func wordsOf(text string) []string {
	f := strings.Fields(text)
	var out []string
	for i := 0; i < len(f); i++ {
		if f[i] == "P" && i+2 < len(f) && f[i+1] == "=" && strings.HasPrefix(f[i+2], "NP") {
			out = append(out, f[i]+" = "+f[i+2])
			i += 2
			continue
		}
		out = append(out, f[i])
	}
	return out
}

// knownResults checks the one-time MAC and the message format against the
// published test vectors (white paper appendix A).
func knownResults() result {
	f, err := vectors.Load()
	if err != nil {
		return failf("the published examples built into openxor can't be read (%v). Don't use this copy of openxor.", err)
	}
	if err := checkVectors(f); err != nil {
		return failf("%v. openxor's arithmetic is wrong on this computer, so don't use it here, and please report this.", err)
	}
	return passf("the one-time MAC, which detects changed messages, and the message format give the results "+
		"published in appendix A of the white paper (%d MAC and %d message examples).", len(f.MAC), len(f.Messages))
}

// checkVectors checks every vector in f and describes the first that fails.
func checkVectors(f *vectors.File) error {
	if len(f.MAC) == 0 || len(f.Messages) == 0 {
		return errors.New("the published examples built into openxor are missing")
	}
	for _, v := range f.MAC {
		tag, err := mac.Sum(v.Message, v.Key)
		if err != nil || !bytes.Equal(tag[:], v.Tag) || !mac.Verify(v.Message, v.Key, v.Tag) {
			return fmt.Errorf("the one-time MAC gave the wrong result for the example %q", v.Name)
		}
	}
	for _, v := range f.Messages {
		if err := checkMessage(v); err != nil {
			return fmt.Errorf("the message format gave the wrong result for the example %q: %v", v.Name, err)
		}
	}
	return nil
}

func checkMessage(v vectors.Message) error {
	p := message.Plain{Kind: message.KindText, Content: v.Content}
	if v.Kind == "file" {
		p = message.Plain{Kind: message.KindFile, Name: v.FileName, Content: v.Content}
	}
	msg, err := message.Seal(p, v.Offset, v.Pad)
	switch {
	case err != nil:
		return err
	case !bytes.Equal(msg, v.Binary):
		return errors.New("sealing gave different bytes")
	case message.Line(msg) != v.Line:
		return errors.New("the one-line form is different")
	case message.Block(msg) != v.Block:
		return errors.New("the block form is different")
	}
	for _, text := range []string{v.Line, v.Block} {
		if got, err := message.Parse(text); err != nil || !bytes.Equal(got, v.Binary) {
			return errors.New("reading a text form back gave different bytes")
		}
	}
	got, err := message.Open(v.Binary, v.Pad)
	if err != nil {
		return err
	}
	if got.Kind != p.Kind || got.Name != p.Name || !bytes.Equal(got.Content, p.Content) {
		return errors.New("opening gave a different message")
	}
	return nil
}

// roundTrip seals a text message and a file with random pad bytes, opens them
// again, and checks that a changed message, or the wrong pad bytes, are refused.
func roundTrip() result {
	plains := []message.Plain{
		{Kind: message.KindText, Content: []byte("Hasta la vista, baby")},
		{Kind: message.KindFile, Name: "selftest.bin", Content: bytes.Repeat([]byte{0, 1, 2, 0xff}, 1000)},
	}
	for _, p := range plains {
		need, err := message.Need(p)
		if err != nil {
			return failf("%v", err)
		}
		pad := make([]byte, need)
		if _, err := io.ReadFull(rand.Reader, pad); err != nil {
			return failf("couldn't read this computer's randomness: %v", err)
		}
		msg, err := message.Seal(p, 4096, pad)
		if err != nil {
			return failf("couldn't seal a message: %v", err)
		}
		got, err := message.Open(msg, pad)
		if err != nil || got.Kind != p.Kind || got.Name != p.Name || !bytes.Equal(got.Content, p.Content) {
			return failf("a message sealed with random pad bytes didn't open again correctly.")
		}
		for _, i := range []int{0, 1, 2, message.HeaderSize, len(msg) - 1} {
			changed := bytes.Clone(msg)
			changed[i] ^= 1
			if _, err := message.Open(changed, pad); err == nil {
				return failf("a message with one bit changed, in byte %d, was accepted.", i)
			}
		}
		wrong := bytes.Clone(pad)
		wrong[0] ^= 1
		if _, err := message.Open(msg, wrong); !errors.Is(err, message.ErrAuth) {
			return failf("a message opened with the wrong pad bytes was accepted.")
		}
		clear(pad)
		clear(wrong)
	}
	return passf("a text message and a file sealed with random pad bytes open again, " +
		"and openxor refuses them if one bit is changed or the pad bytes are wrong.")
}

// vaultRoundTrip makes two test vaults in a temporary folder, with small
// Argon2id settings so that it's quick, gives them matching pads, sends a
// message from one to the other, and checks that it can be read only once.
func vaultRoundTrip() (res result) {
	dir, err := os.MkdirTemp("", "openxor-selftest-")
	if err != nil {
		return failf("couldn't make a temporary folder: %v", err)
	}
	var opened []*vault.Vault
	defer func() {
		// Close every vault file first: Windows can't remove open files.
		for _, v := range opened {
			v.Close()
		}
		if err := os.RemoveAll(dir); err != nil && res.ok {
			res = failf("everything worked, but the temporary folder %s couldn't be removed: %v", dir, err)
		}
	}()
	keep := func(v *vault.Vault, err error) (*vault.Vault, error) {
		if v != nil {
			opened = append(opened, v)
		}
		return v, err
	}

	small := vault.Settings{MemoryKiB: 1 << 10, Passes: 1, Lanes: 1}
	pathA, pathB := filepath.Join(dir, "jamie.oxv"), filepath.Join(dir, "sam.oxv")
	jamiePW, samPW := []byte("jamie's selftest password"), []byte("sam's selftest password")
	code, err := words.PickupCode()
	if err != nil {
		return failf("couldn't make a pickup code: %v", err)
	}
	a, err := keep(vault.Create(pathA, jamiePW, small, false))
	if err != nil {
		return failf("couldn't create a vault in %s: %v", dir, err)
	}
	b, err := keep(vault.Create(pathB, []byte(code), small, true))
	if err != nil {
		return failf("couldn't create a vault in %s: %v", dir, err)
	}
	if err := vault.MakePair(a, b, "sam", "jamie", 4096, 4096, entropy.NewReader(rand.Reader), 0); err != nil {
		return failf("couldn't give two test vaults matching pads: %v", err)
	}

	// Sam opens their vault with the pickup code and chooses a password.
	b.Close()
	if b, err = keep(vault.Open(pathB, []byte(code))); err != nil {
		return failf("the pickup code didn't open the test vault: %v", err)
	}
	if err := b.ChangePassword(samPW, small); err != nil {
		return failf("couldn't change the test vault's password: %v", err)
	}
	b.Close()
	if v, err := keep(vault.Open(pathB, []byte(code))); err == nil {
		v.Close()
		return failf("the pickup code still opened the test vault after a password was chosen.")
	} else if !errors.Is(err, vault.ErrPassword) {
		return failf("couldn't open the test vault again: %v", err)
	}
	if b, err = keep(vault.Open(pathB, samPW)); err != nil {
		return failf("the new password didn't open the test vault: %v", err)
	}

	// Jamie sends a message; Sam reads it.
	p := message.Plain{Kind: message.KindText, Content: []byte("Hasta la vista, baby")}
	n, err := message.Need(p)
	if err != nil {
		return failf("%v", err)
	}
	off, pad, err := a.Take("sam", n)
	if err != nil {
		return failf("couldn't take pad bytes from the test vault: %v", err)
	}
	sealed, err := message.Seal(p, off, pad)
	clear(pad)
	if err != nil {
		return failf("couldn't seal a message: %v", err)
	}
	off, n, err = message.Inspect(sealed)
	if err != nil {
		return failf("couldn't read the sealed message: %v", err)
	}
	pad, err = b.Peek("jamie", off, n)
	if err != nil {
		return failf("couldn't read the pad bytes in the other test vault: %v", err)
	}
	got, err := message.Open(sealed, pad)
	clear(pad)
	if err != nil || !bytes.Equal(got.Content, p.Content) {
		return failf("a message sent from one test vault didn't open in the other.")
	}
	if err := b.Erase("jamie", off, n); err != nil {
		return failf("couldn't erase the message's pad bytes: %v", err)
	}

	// It can't be opened a second time, even after the vault is closed and opened again.
	for again := range 2 {
		if again == 1 {
			b.Close()
			if b, err = keep(vault.Open(pathB, samPW)); err != nil {
				return failf("couldn't open the test vault again: %v", err)
			}
		}
		if _, err := b.Peek("jamie", off, n); !errors.Is(err, vault.ErrAlreadyRead) {
			return failf("a message could be read twice: its pad bytes weren't erased.")
		}
	}
	return passf("two test vaults in a temporary folder were given matching pads, and the pickup code " +
		"stopped working once a password was chosen. A message sent from one vault opened in the other, " +
		"its pad bytes were erased, and it couldn't be opened a second time, even after the vault was " +
		"closed and opened again.")
}

// randomness checks that the health tests catch broken sources, then runs them
// over healthBytes of this computer's standard randomness.
func randomness() result {
	broken := []struct {
		what string
		src  io.Reader
	}{
		{"a source stuck on one value", bytes.NewReader(make([]byte, 4096))},
		{"a source that switches between two values", bytes.NewReader(bytes.Repeat([]byte{0x55, 0xaa}, 2048))},
	}
	for _, b := range broken {
		if _, err := io.ReadFull(entropy.NewReader(b.src), make([]byte, 4096)); !errors.Is(err, entropy.ErrHealth) {
			return failf("the health tests didn't catch %s, so they can't be trusted on this computer.", b.what)
		}
	}

	r := entropy.NewReader(systemRandom)
	buf := make([]byte, 64<<10)
	defer clear(buf)
	for done := 0; done < healthBytes; done += len(buf) {
		_, err := io.ReadFull(r, buf)
		switch {
		case errors.Is(err, entropy.ErrHealth):
			return failf("this computer's standard randomness failed a health test, "+
				"so openxor generate and openxor scramble would stop on this computer.\n%s.", healthDetail(err))
		case err != nil:
			return failf("couldn't read this computer's standard randomness: %v", err)
		}
	}
	return passf("%s of this computer's standard randomness passed the two health tests from "+
		"NIST SP 800-90B (repetition count and adaptive proportion), which also caught a stuck "+
		"source and a repeating one, as they should.\n"+
		"These tests catch randomness that has broken down. They can't show that it is "+
		"unpredictable, so pads and shards made from it alone are labelled \"standard randomness: not P = NP-proof\"; "+
		"openxor generate and openxor scramble mix in hardware randomness (the next check) to avoid that.",
		humanSize(healthBytes))
}

// hardwareRandomness finds this computer's hardware randomness, and the USB
// generator at device if it isn't empty, and lists each source, whether it
// passed the health tests, and its speed.
func hardwareRandomness(device string) result {
	var lines []string
	var passed []*hwrand.Source
	deviceFailed := false
	for _, s := range findHardware(device) {
		if !s.OK() {
			lines = append(lines, fmt.Sprintf("- %s, %s: can't be used, because %s.", s.Name, s.About, explainSource(s.Err)))
			deviceFailed = deviceFailed || s.Path != ""
			continue
		}
		passed = append(passed, s)
		lines = append(lines, fmt.Sprintf("- %s, %s: passed the health tests. Its bytes measured %.1f bits of "+
			"randomness each, and openxor counts only %g; it makes about %s of random bytes per second.",
			s.Name, s.About, min(s.MCV, s.Lag), s.Assumed, humanSize(uint64(s.Speed))))
	}
	if why := hwrand.NoInstruction(); why != "" {
		lines = append(lines, "- no processor noise instruction: "+why+".")
	}
	list := strings.Join(lines, "\n")
	switch {
	case deviceFailed:
		return failf("the USB random number generator can't be used. Check that it's plugged in and "+
			"that the path is right.\n%s", list)
	case len(passed) == 0:
		return failf("openxor found no hardware randomness here that it can use, so pads and shards made here "+
			"can't be P = NP-proof: openxor generate and openxor scramble make them only with --standard-randomness, "+
			"labelled \"standard randomness: not P = NP-proof\". A USB random number generator would "+
			"fix this; check one with openxor selftest --rng PATH.\n%s", list)
	}
	return passf("openxor found %s of hardware randomness, and openxor generate and openxor scramble mix %s with this "+
		"computer's standard randomness, at about %s per second, so pads and shards made here are P = NP-proof.\n%s",
		count(len(passed), "source"), pick(len(passed) == 1, "it", "them"), humanSize(uint64(mixSpeed(passed))), list)
}

// healthDetail says what a health test error says happened, without the
// error's prefix.
func healthDetail(err error) string {
	msg := err.Error()
	if _, after, ok := strings.Cut(msg, entropy.ErrHealth.Error()+": "); ok {
		msg = after
	}
	msg = strings.TrimSuffix(msg, ".")
	if msg == "" {
		return msg
	}
	return strings.ToUpper(msg[:1]) + msg[1:]
}

// pick returns a if cond is true, otherwise b.
func pick(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// unlocking checks that the computer has the memory that unlocking a vault
// needs, then times one unlock: one Argon2id run with the settings openxor
// generate would use.
func unlocking(harder bool) result {
	s := settings(harder)
	name := "the standard settings"
	if harder {
		name = "the --harder settings"
	}
	need := uint64(s.MemoryKiB) << 10
	passes := fmt.Sprintf("%d passes", s.Passes)
	if s.Passes == 1 {
		passes = "1 pass"
	}
	what := fmt.Sprintf("%s (%s of memory, %s over it)", name, humanSize(need), passes)
	advice := "Close other programs and run openxor selftest again."
	if harder {
		advice = "Close other programs and try again, or use the standard settings on this computer."
	}

	// macOS doesn't give a simple figure for free memory, so there openxor
	// asks for no more than half of all the memory the computer has.
	free, total := freeMemory()
	var enough string
	switch {
	case free > 0 && free < need:
		return failf("a vault with %s needs more memory to unlock than this computer has free "+
			"right now (%s), so openxor didn't try. %s", what, humanSize(free), advice)
	case free == 0 && total > 0 && total/2 < need:
		return failf("a vault with %s needs more than half of all this computer's memory (%s) "+
			"to unlock, so openxor didn't try. %s", what, humanSize(total), advice)
	case free > 0:
		enough = fmt.Sprintf("There was enough memory: it needs %s, and %s was free.", humanSize(need), humanSize(free))
	case total > 0:
		enough = fmt.Sprintf("There was enough memory: it needs %s, and this computer has %s.", humanSize(need), humanSize(total))
	default:
		enough = "openxor couldn't find out how much memory this computer has free."
	}

	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return failf("couldn't read this computer's randomness: %v", err)
	}
	start := time.Now()
	key := argon2.IDKey([]byte("openxor selftest"), salt, s.Passes, s.MemoryKiB, s.Lanes, 32)
	took := time.Since(start)
	clear(key)

	if took > slowUnlock {
		slow := "Vaults will still open here, just slowly."
		if harder {
			slow = "Vaults made with --harder will still open here, just slowly; the standard settings may suit this computer better."
		}
		return failf("one unlock with %s took %s on this computer, longer than the %s openxor aims for. %s\n%s",
			what, seconds(took), seconds(slowUnlock), slow, enough)
	}
	return passf("one unlock with %s took %s on this computer.\n%s", what, seconds(took), enough)
}

func seconds(d time.Duration) string {
	if d < 100*time.Millisecond {
		return "less than 0.1 seconds"
	}
	return fmt.Sprintf("%.1f seconds", d.Seconds())
}
