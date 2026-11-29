// SPDX-License-Identifier: Apache-2.0

// Package cli implements the openxor command.
package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"openxor.com/internal/words"
	"openxor.com/message"
	"openxor.com/vault"
)

// Version is set at release time with -ldflags "-X openxor.com/internal/cli.Version=...".
var Version = "0.0.0-dev"

// testSettings, when set by tests in this package, replaces the Argon2id
// settings so tests run quickly. It cannot be set from outside the package.
var testSettings *vault.Settings

var usage = `openxor: one-time pads that stay secure even if P = NP

Usage:
  openxor
  openxor generate --vault YOU.oxv --name YOU --contact NAME --contact-vault NAME.oxv
                   [--size 1GB] [--harder] [--rng PATH] [--standard-randomness]
  openxor open --vault FILE
  openxor send --vault FILE --to NAME [--file FILE] [--block] [--out FILE]
  openxor receive --vault FILE [--in FILE] [--out-dir DIR]
  openxor status --vault FILE
  openxor forget --vault FILE [--yes] NAME
  openxor forget --no-preserve [--vault FILE] [--practice]
  openxor scramble [FILE or FOLDER] [--shards N --required K] [--out DIR]
                   [--rng PATH] [--standard-randomness]
  openxor unscramble SHARD... [--out DIR] [--skip-damaged]
  openxor selftest [--harder] [--rng PATH]
  openxor version

Run openxor on its own, at a terminal, for a menu that asks for each value in
turn. Start there if you're new.

openxor generate makes pads from hardware randomness: tiny variations in how
long the processor takes for the same task, the processor's noise instruction
where it has one, and a USB random number generator if you give its path with
--rng (such as /dev/ttyACM0, /dev/cu.usbmodem1101 or COM3). It mixes them with
the computer's standard randomness. Without --size, it picks a size that takes
about 10 minutes to make. If it finds no hardware randomness, it makes nothing
unless you add --standard-randomness; those pads are labelled "standard
randomness: not P = NP-proof".

Passwords and pickup codes are typed at the terminal and never shown. For
scripts, --password-file and --new-password-file read them from a file instead.
Never put a password on the command line.

forget --no-preserve is the emergency wipe. It destroys a whole vault without
its password, once you have typed three words shown on screen. Add --practice
to go through every step without deleting anything.

scramble turns a file, a folder or a typed secret into shards to keep in
different places, and unscramble rebuilds it from enough of them. Neither
needs a vault. scramble makes the shards from hardware randomness, as generate
makes pads, and the same --rng and --standard-randomness work for it. Keep at
least one shard where nobody else can read it: unscramble's check that
nothing was changed rests on it. unscramble refuses damaged shards unless you
add --skip-damaged.

openxor is experimental and has not been independently audited.
More: https://openxor.com
`

// Run runs the openxor command with args (without the program name) and returns
// the process exit code: 0 for success, 1 for an error, 2 for a usage mistake.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if consoleFor(stdin) == nil {
			fmt.Fprint(stderr, usage)
			return 2
		}
		return report(runMenu(stdin, stdout, stderr), stderr)
	}
	var err error
	switch args[0] {
	case "generate":
		err = cmdGenerate(args[1:], stdin, stdout, stderr)
	case "open":
		err = cmdOpen(args[1:], stdin, stdout, stderr)
	case "send":
		err = cmdSend(args[1:], stdin, stdout, stderr)
	case "receive":
		err = cmdReceive(args[1:], stdin, stdout, stderr)
	case "status":
		err = cmdStatus(args[1:], stdin, stdout, stderr)
	case "forget":
		err = cmdForget(args[1:], stdin, stdout, stderr)
	case "scramble":
		err = cmdScramble(args[1:], stdin, stdout, stderr)
	case "unscramble":
		err = cmdUnscramble(args[1:], stdin, stdout, stderr)
	case "selftest":
		err = cmdSelftest(args[1:], stdin, stdout, stderr)
	case "version", "-version", "--version":
		printVersion(stdout)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "openxor: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	return report(err, stderr)
}

// report prints err, if there is one, and returns the exit code for it.
func report(err error, stderr io.Writer) int {
	var u usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &u):
		fmt.Fprintf(stderr, "openxor: %s\n", u.msg)
		return 2
	default:
		fmt.Fprintf(stderr, "openxor: %s\n", err)
		return 1
	}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// friendly is an error explained in plain words, often with the next step to
// take. errors.Is still sees the error underneath.
type friendly struct {
	msg string
	err error
}

func (e friendly) Error() string { return e.msg }

func (e friendly) Unwrap() error { return e.err }

// errQuit means the person chose to stop, or the input ended (Ctrl-D).
var errQuit = errors.New("stopped before finishing; nothing more was done")

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("openxor "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func need(values map[string]string) error {
	for name, v := range values {
		if v == "" {
			return usageError{"--" + name + " is required"}
		}
	}
	return nil
}

func settings(harder bool) vault.Settings {
	if testSettings != nil {
		return *testSettings
	}
	if harder {
		return vault.Harder
	}
	return vault.Standard
}

// terminal returns stdin as a terminal file, or nil if it is not one.
func terminal(stdin io.Reader) *os.File {
	if f, ok := stdin.(*os.File); ok && isTerminal(f) {
		return f
	}
	return nil
}

// readSecret returns a password or pickup code: the first line of file if
// given, otherwise typed at the terminal without being shown.
func readSecret(file, prompt string, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		line, _, _ := bytes.Cut(b, []byte("\n"))
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			return nil, fmt.Errorf("%s is empty", file)
		}
		return bytes.Clone(line), nil
	}
	c := consoleFor(stdin)
	if c == nil {
		return nil, usageError{"there is no terminal to type a password in; use --password-file"}
	}
	fmt.Fprint(stderr, prompt)
	pw, err := c.readHidden()
	fmt.Fprintln(stderr)
	if errors.Is(err, io.EOF) && len(pw) == 0 {
		return nil, errQuit
	}
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("nothing was typed")
	}
	return pw, nil
}

// newSecret asks for a new password twice, or reads it from file.
func newSecret(file, what string, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	if file != "" {
		pw, err := readSecret(file, "", stdin, stderr)
		if err == nil && len(pw) < 8 {
			clear(pw)
			return nil, errors.New("the password must be at least 8 characters")
		}
		return pw, err
	}
	for {
		a, err := readSecret("", "Choose "+what+": ", stdin, stderr)
		if err != nil {
			return nil, err
		}
		if len(a) < 8 {
			clear(a)
			fmt.Fprintln(stderr, "Use at least 8 characters. A few random words is best.")
			continue
		}
		b, err := readSecret("", "Type it again: ", stdin, stderr)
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

// inspect reads a vault's header, as vault.Inspect does, and explains what's
// wrong in plain words. A vault that another openxor has open is refused
// here, before any password is asked for.
func inspect(path string) (vault.Info, error) {
	info, err := vault.Inspect(path)
	if err == nil && info.InUse {
		err = vault.ErrInUse
	}
	if err != nil {
		return info, explainVault(err, path)
	}
	return info, nil
}

func openVault(path, pwFile string, stdin io.Reader, stderr io.Writer) (*vault.Vault, error) {
	info, err := inspect(path)
	if err != nil {
		return nil, err
	}
	if info.Pickup {
		return nil, fmt.Errorf("%s is still locked with its pickup code, the four words and a number that came with it. If you made it for a contact, don't open it: give it to them. If it's yours, open it first, to choose your own password: openxor open --vault %s", path, path)
	}
	pw, err := readSecret(pwFile, "Password for "+filepath.Base(path)+": ", stdin, stderr)
	if err != nil {
		return nil, err
	}
	defer clear(pw)
	v, err := vault.Open(path, pw)
	if err != nil {
		return nil, explainVault(err, path)
	}
	return v, nil
}

// explainVault puts an error from finding or unlocking a vault into plain
// words, with what to do next.
func explainVault(err error, path string) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return friendly{fmt.Sprintf("there's no file at %s. Check the name and the folder; vault files end in .oxv. To make a new pair of vaults, run openxor on its own, or openxor generate", path), err}
	case errors.Is(err, vault.ErrFormat):
		if st, serr := os.Stat(path); serr == nil && st.IsDir() {
			return friendly{fmt.Sprintf("%s is a folder, not a vault. Give the vault file inside it instead; vault files end in .oxv", path), err}
		}
		return friendly{fmt.Sprintf("%s isn't an openxor vault, or it has been wiped", path), err}
	case errors.Is(err, vault.ErrPassword):
		return friendly{fmt.Sprintf("that password doesn't unlock %s. Passwords are case-sensitive, so check Caps Lock and try again", filepath.Base(path)), err}
	case errors.Is(err, vault.ErrInUse):
		return friendly{fmt.Sprintf("%s is open in another openxor window. Close that one first, then try again", filepath.Base(path)), err}
	}
	return err
}

// pickupHelp explains a pickup code that didn't open a vault, without
// repeating what was typed.
func pickupHelp(typed, path string, err error) error {
	what := "that pickup code doesn't open " + filepath.Base(path)
	if !looksLikePickupCode(typed) {
		what = "that doesn't look like a pickup code, and it doesn't open " + filepath.Base(path)
	}
	return friendly{what + `.
  A pickup code is four words and a number, such as "maple orbit river stone 42".
  Whoever made this vault was shown it once, and should have given it to you
  separately from the vault: out loud or in a phone call. Capitals and extra
  spaces don't matter. If you don't have it, ask them; nobody can recover it.`, err}
}

func looksLikePickupCode(s string) bool {
	f := strings.Fields(s)
	if len(f) != 5 {
		return false
	}
	n, err := strconv.Atoi(f[4])
	return err == nil && n >= 10 && n <= 99
}

// parseSize reads sizes like 40MB, 1GB or 65536. K, M and G are powers of 1024.
// The result is rounded up to a multiple of 16.
func parseSize(s string) (uint64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimSuffix(strings.TrimSuffix(t, "B"), "I")
	mult := uint64(1)
	if n := len(t); n > 0 {
		switch t[n-1] {
		case 'K':
			mult, t = 1<<10, t[:n-1]
		case 'M':
			mult, t = 1<<20, t[:n-1]
		case 'G':
			mult, t = 1<<30, t[:n-1]
		}
	}
	v, err := strconv.ParseUint(strings.TrimSpace(t), 10, 64)
	if err != nil || v == 0 || v > (1<<40)/mult {
		return 0, usageError{fmt.Sprintf("can't read the size %q; use a size like 40MB or 1GB", s)}
	}
	size := (v*mult + 15) &^ 15
	if size < 4096 {
		return 0, usageError{"the pad size must be at least 4KB"}
	}
	return size, nil
}

func humanSize(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

func labels(f vault.Flags) string {
	var l []string
	if f&vault.HardwareRandom == 0 {
		l = append(l, "standard randomness: not P = NP-proof")
	}
	if f&vault.SentOverNetwork != 0 {
		l = append(l, "travelled over the internet: not P = NP-proof")
	}
	if len(l) == 0 {
		return ""
	}
	return "  [" + strings.Join(l, "] [") + "]"
}

func printStatus(v *vault.Vault, path string, stdout io.Writer) {
	contacts := v.Contacts()
	fmt.Fprintf(stdout, "Vault %s\n", path)
	if len(contacts) == 0 {
		fmt.Fprintln(stdout, "  no contacts yet")
		return
	}
	for _, c := range contacts {
		fmt.Fprintf(stdout, "  %s: %s of %s left for sending%s\n", c.Name, humanSize(c.SendLeft), humanSize(c.SendSize), labels(c.Flags))
	}
}

// cmdGenerate generates a pair of vaults holding matching pads: the user's own
// (created, or opened if it exists) and a new one for their contact, locked
// with a pickup code.
func cmdGenerate(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("generate", stderr)
	vaultPath := fs.String("vault", "", "your vault file; created if it doesn't exist")
	you := fs.String("name", "", "your name, as your contact will see it")
	them := fs.String("contact", "", "your contact's name")
	themPath := fs.String("contact-vault", "", "where to create your contact's vault file")
	padSize := fs.String("size", "", "pad size for each direction, such as 40MB or 1GB; without it, a size that takes about 10 minutes to make")
	harder := fs.Bool("harder", false, "slower to unlock, and slower for a thief to guess")
	device := fs.String("rng", "", "also use the USB random number generator at this path, such as /dev/ttyACM0, /dev/cu.usbmodem1101 or COM3")
	standard := fs.Bool("standard-randomness", false, "if no hardware randomness is found, make the pads from this computer's standard randomness alone, labelled not P = NP-proof")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *vaultPath, "name": *you, "contact": *them, "contact-vault": *themPath}); err != nil {
		return err
	}
	var size uint64
	if *padSize != "" {
		var err error
		if size, err = parseSize(*padSize); err != nil {
			return err
		}
	}
	rnd, err := findRandomness(*device, stderr)
	if err != nil {
		return err
	}
	if !rnd.hasHardware() {
		if !*standard {
			return needHardware(*device)
		}
		say(stderr, "No hardware randomness found, so, as --standard-randomness asks, these pads come "+
			"from this computer's standard randomness alone, labelled \"standard randomness: not P = NP-proof\".")
	}
	size = planSize(size, rnd, stderr)
	s := settings(*harder)
	mine, made, err := openOrCreate(*vaultPath, *pwFile, s, stdin, stderr)
	if err != nil {
		return err
	}
	defer mine.Close()
	return makePair(pairPlan{mine: mine, minePath: *vaultPath, madeMine: made, you: *you, them: *them, themPath: *themPath, size: size, s: s, rnd: rnd}, stdout, stderr)
}

// openOrCreate unlocks the vault at path, or creates it, locked with a new
// password, if there is no file there yet. made reports that it created it.
func openOrCreate(path, pwFile string, s vault.Settings, stdin io.Reader, stderr io.Writer) (v *vault.Vault, made bool, err error) {
	_, err = os.Stat(path)
	if err == nil {
		v, err = openVault(path, pwFile, stdin, stderr)
		return v, false, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	pw, err := newSecret(pwFile, "a password for your vault", stdin, stderr)
	if err != nil {
		return nil, false, err
	}
	defer clear(pw)
	v, err = vault.Create(path, pw, s, false)
	return v, err == nil, err
}

// pairPlan is a pair of vaults to generate: pads for the contact them, made
// from rnd, are added to the user's own vault, mine, at minePath, and their
// new vault is created at themPath. madeMine says that this run of openxor
// created mine.
type pairPlan struct {
	mine     *vault.Vault
	minePath string
	madeMine bool
	you      string
	them     string
	themPath string
	size     uint64
	s        vault.Settings
	rnd      padRandomness
}

// makePair generates the pair of vaults p plans: it creates the contact's
// vault, locked with a new pickup code, writes matching pads made from p.rnd
// to it and to the user's, and shows the pickup code once. If anything fails,
// it removes every vault file this run created, the user's own included, and
// its error says what was and wasn't changed.
func makePair(p pairPlan, stdout, stderr io.Writer) error {
	for _, c := range p.mine.Contacts() {
		if c.Name == p.them {
			return p.undo(nil, false, fmt.Sprintf("your vault already has a contact called %q; choose a different name for this pair, such as %q", p.them, p.them+"-2"), nil)
		}
	}
	code, err := words.PickupCode()
	if err != nil {
		return p.undo(nil, false, "a pickup code couldn't be made", err)
	}
	theirs, err := vault.Create(p.themPath, []byte(code), p.s, true)
	if errors.Is(err, vault.ErrExists) {
		return p.undo(nil, false, fmt.Sprintf("%s already exists, and openxor won't overwrite it; choose a different file for your contact's vault", p.themPath), nil)
	}
	if err != nil {
		return p.undo(nil, false, p.themPath+" couldn't be created", err)
	}
	src, flags, stop, err := p.rnd.start()
	if err != nil {
		return p.padsFailed(theirs, err)
	}
	fmt.Fprintf(stderr, "Writing %s of pad in each direction to both vaults…\n", humanSize(p.size))
	prog := startProgress(stderr, 2*p.size, "pad")
	err = vault.MakePair(p.mine, theirs, p.them, p.you, p.size, p.size, prog.reader(src), flags)
	prog.finish(err == nil)
	stop()
	if err != nil {
		return p.padsFailed(theirs, err)
	}
	if err := theirs.Close(); err != nil {
		return p.undo(theirs, true, p.themPath+" couldn't be closed after writing", err)
	}

	fmt.Fprintf(stderr, `✓ Generated a pair of vaults with matching pads, %s in each direction,
  checked byte for byte. In %s you are %q; in your vault they are %q.
  %s

Next:
  1. Give %s to %s in person, or post it in a tamper-evident bag.
  2. Tell them the pickup code below separately: out loud or in a phone call,
     never in the same parcel or message as the vault.
  3. They run: openxor open --vault %s

Pickup code (shown once):
`, humanSize(p.size), filepath.Base(p.themPath), p.you, p.them, p.rnd.words(), p.themPath, p.them, filepath.Base(p.themPath))
	fmt.Fprintln(stdout, code)
	return nil
}

// undo is called when generating the pair fails, for the reason why and the
// error err, if there is one. It removes every vault file this run created:
// the contact's, theirs, if it was created, and the user's own if madeMine,
// closing each first. paired means the pads were already added to the
// user's vault; if that vault was there before, undo erases them again. The
// error it returns says what was and wasn't changed.
func (p pairPlan) undo(theirs *vault.Vault, paired bool, why string, err error) error {
	msg := why
	if err != nil {
		msg += fmt.Sprintf(" (%v)", err)
	}
	msg += "."
	var removed, left []string
	remove := func(v *vault.Vault, path string) {
		v.Close()
		if rerr := os.Remove(path); rerr != nil {
			left = append(left, fmt.Sprintf(" %s couldn't be removed (%v). It holds no pads that anyone can use, so delete it yourself.", path, rerr))
			return
		}
		removed = append(removed, path)
	}
	if theirs != nil {
		remove(theirs, p.themPath)
	}
	if p.madeMine {
		remove(p.mine, p.minePath)
	}
	switch len(removed) {
	case 1:
		msg += fmt.Sprintf(" %s, which openxor had just created, was removed again.", removed[0])
	case 2:
		msg += fmt.Sprintf(" %s and %s, which openxor had just created, were removed again.", removed[0], removed[1])
	}
	msg += strings.Join(left, "")
	if !p.madeMine {
		switch {
		case !paired:
			msg += fmt.Sprintf(" Your vault %s is as it was.", p.minePath)
		case p.mine.Forget(p.them) == nil:
			msg += fmt.Sprintf(" Your vault %s is as it was: the pads just added for %s were erased again.", p.minePath, p.them)
		default:
			msg += fmt.Sprintf(" Your vault %s still has pads for %s that nobody else has. Erase them with: openxor forget --vault %s %s", p.minePath, p.them, p.minePath, p.them)
		}
	}
	return friendly{msg, err}
}

func cmdOpen(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("open", stderr)
	path := fs.String("vault", "", "the vault file")
	pwFile := fs.String("password-file", "", "read the pickup code or password from this file")
	newPwFile := fs.String("new-password-file", "", "on first use, read your new password from this file")
	arrived := fs.String("arrived", "", "on first use, how the vault reached you: in-person, post or internet")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *path}); err != nil {
		return err
	}
	info, err := inspect(*path)
	if err != nil {
		return err
	}
	var v *vault.Vault
	if info.Pickup {
		v, err = firstOpen(*path, info, *arrived, *pwFile, *newPwFile, stdin, stderr)
	} else {
		v, err = openVault(*path, *pwFile, stdin, stderr)
	}
	if err != nil {
		return err
	}
	defer v.Close()
	printStatus(v, *path, stdout)
	return nil
}

// firstOpen opens a vault that is still locked with its pickup code: it
// checks the code, asks for the owner's own password and replaces the code
// with it. how says how the vault reached its owner (in-person, post or
// internet); if it is empty, firstOpen asks.
func firstOpen(path string, info vault.Info, how, pwFile, newPwFile string, stdin io.Reader, stderr io.Writer) (*vault.Vault, error) {
	if how == "" {
		var err error
		if how, err = askArrival(stdin, stderr); err != nil {
			return nil, err
		}
	}
	if how != "in-person" && how != "post" && how != "internet" {
		return nil, usageError{"--arrived must be in-person, post or internet"}
	}
	code, err := readSecret(pwFile, "Pickup code: ", stdin, stderr)
	if err != nil {
		return nil, err
	}
	typed := words.Normalize(string(code))
	clear(code)
	v, err := vault.Open(path, []byte(typed))
	if errors.Is(err, vault.ErrPassword) {
		return nil, pickupHelp(typed, path, err)
	}
	if err != nil {
		return nil, explainVault(err, path)
	}
	pw, err := newSecret(newPwFile, "your own password for this vault", stdin, stderr)
	if err != nil {
		v.Close()
		return nil, err
	}
	err = v.ChangePassword(pw, info.Settings)
	clear(pw)
	if err == nil && how == "internet" {
		for _, c := range v.Contacts() {
			if err = v.SetFlags(c.Name, c.Flags|vault.SentOverNetwork); err != nil {
				break
			}
		}
	}
	if err != nil {
		v.Close()
		return nil, err
	}
	fmt.Fprintln(stderr, "✓ The pickup code no longer works. Only your password opens this vault now.")
	return v, nil
}

func askArrival(stdin io.Reader, stderr io.Writer) (string, error) {
	c := consoleFor(stdin)
	if c == nil {
		return "", usageError{"use --arrived to say how the vault reached you: in-person, post or internet"}
	}
	i, err := choose(c, stderr, "How did this vault reach you? openxor records this, because pads sent over the\ninternet are not P = NP-proof.", []string{
		"handed over in person",
		"by post or courier",
		"over the internet",
	})
	if err != nil {
		return "", err
	}
	return []string{"in-person", "post", "internet"}[i], nil
}

func cmdSend(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("send", stderr)
	path := fs.String("vault", "", "your vault file")
	to := fs.String("to", "", "the contact to send to")
	file := fs.String("file", "", "send this file instead of typed text")
	block := fs.Bool("block", false, "write text as a block for email instead of one line")
	out := fs.String("out", "", "write the message to this file instead of the screen")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *path, "to": *to}); err != nil {
		return err
	}
	// A file that's already there is refused now, before the password is
	// asked for. sendPlain checks again, as it creates the file.
	if *out != "" {
		if _, err := os.Lstat(*out); err == nil {
			return outExists(*out)
		}
	}

	var p message.Plain
	if *file != "" {
		var err error
		if p, err = readFilePlain(*file); err != nil {
			return err
		}
	}

	// Unlock first, so the password is asked for before the message is typed.
	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	if err := hasContact(v, *to); err != nil {
		return err
	}
	if *file == "" {
		if consoleFor(stdin) != nil {
			fmt.Fprintln(stderr, "Type your message, then press Ctrl-D (Ctrl-Z then Enter on Windows):")
		}
		data, err := readToEnd(stdin)
		if err != nil {
			return err
		}
		text := strings.TrimRight(string(data), "\r\n")
		if text == "" {
			return usageError{"there is nothing to send; type a message, pipe one in, or use --file to send a file"}
		}
		p = message.Plain{Kind: message.KindText, Content: []byte(text)}
	}
	return sendPlain(v, *to, p, delivery{out: *out, block: *block}, stdout, stderr)
}

// readFilePlain reads a file to send and checks that a message can carry it.
func readFilePlain(path string) (message.Plain, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return message.Plain{}, fmt.Errorf("there's no file at %s; check the name and the folder", path)
	}
	if err != nil {
		return message.Plain{}, err
	}
	p := message.Plain{Kind: message.KindFile, Name: filepath.Base(path), Content: data}
	if _, err := message.Need(p); err != nil {
		return message.Plain{}, err
	}
	return p, nil
}

// delivery says where a sealed message goes. With nothing set, text is shown
// on the screen as one line, and a file is saved as msg-<offset>.oxr.
type delivery struct {
	// out is the file to save the message in.
	out string

	// block shows or saves text as a block for email instead of one line.
	block bool

	// save saves text in a file named msg-<offset>.oxr, as for a file.
	save bool
}

// outExists explains that the file named with --out is already there.
func outExists(name string) error {
	return fmt.Errorf("%s already exists, and openxor won't overwrite it. Nothing was sent, and no pad was used; choose another file name for --out", name)
}

// sendPlain seals p for the contact to, with the next unused bytes of the pad
// for sending to them, and writes the message where d says.
func sendPlain(v *vault.Vault, to string, p message.Plain, d delivery, stdout, stderr io.Writer) error {
	n, err := message.Need(p)
	if err != nil {
		return err
	}
	// The file named with --out is created first, so that a name that's
	// already taken, or a folder openxor can't write to, is found before any
	// pad is used.
	var out *os.File
	if d.out != "" {
		out, err = os.OpenFile(d.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return outExists(d.out)
		}
		if err != nil {
			return fmt.Errorf("%w; nothing was sent, and no pad was used", err)
		}
		defer func() {
			if out != nil {
				out.Close()
				os.Remove(d.out)
			}
		}()
	}
	off, pad, err := v.Take(to, n)
	if errors.Is(err, vault.ErrPadFull) {
		return padFullHelp(v, to, n, err)
	}
	if err != nil {
		return err
	}
	msg, err := message.Seal(p, off, pad)
	clear(pad)
	if err != nil {
		return err
	}

	switch {
	case p.Kind == message.KindFile || d.out != "" || d.save:
		data := msg
		if p.Kind == message.KindText {
			data = []byte(message.Line(msg) + "\n")
			if d.block {
				data = []byte(message.Block(msg))
			}
		}
		name := d.out
		if out != nil {
			_, err := out.Write(data)
			if err == nil {
				err = out.Close()
			}
			if err != nil {
				return err
			}
			out = nil
		} else {
			// Every contact's pad starts at offset 0, so a message to one
			// contact can already have this name. Add a number instead of
			// failing, which would waste the pad just used.
			name = fmt.Sprintf("msg-%012x.oxr", off)
			for i := 2; ; i++ {
				if _, err := os.Lstat(name); err != nil {
					break // free, or writeNew will say what's wrong
				}
				name = fmt.Sprintf("msg-%012x-%d.oxr", off, i)
			}
			if err := writeNew(name, data); err != nil {
				return err
			}
		}
		fmt.Fprintf(stderr, "Saved %s. Send it any way you like; only %s's vault can open it.\n", name, to)
	case d.block:
		fmt.Fprint(stdout, message.Block(msg))
		fmt.Fprintf(stderr, "Copy the whole block above, from BEGIN to END, and send it to %s any way you like; only their vault can open it.\n", to)
	default:
		fmt.Fprintln(stdout, message.Line(msg))
		fmt.Fprintf(stderr, "Copy the line above, from oxr: to the end, and send it to %s any way you like; only their vault can open it.\n", to)
	}
	fmt.Fprintf(stderr, "✓ %d pad bytes used, and already erased from your vault.\n", n)
	return nil
}

// padFullHelp explains what to do when the pad for sending to a contact runs out.
func padFullHelp(v *vault.Vault, to string, n int, err error) error {
	var left uint64
	for _, c := range v.Contacts() {
		if c.Name == to {
			left = c.SendLeft
		}
	}
	return friendly{fmt.Sprintf("there isn't enough pad left to send this to %s: it needs %s, and %s is left. Send something shorter, or make new pads with %s: generate a pair of vaults again, with a new contact name such as %q", to, humanSize(uint64(n)), humanSize(left), to, to+"-2"), err}
}

// hasContact reports a helpful error if the vault has no contact called name.
func hasContact(v *vault.Vault, name string) error {
	var names []string
	for _, c := range v.Contacts() {
		if c.Name == name {
			return nil
		}
		names = append(names, c.Name)
	}
	if len(names) == 0 {
		return errors.New("this vault has no contacts yet. To add one, generate a pair of vaults: run openxor on its own, or openxor generate")
	}
	return fmt.Errorf("there's no contact called %q in this vault; your contacts are: %s", name, strings.Join(names, ", "))
}

// writeNew creates name with data, refusing to overwrite an existing file.
func writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; openxor won't overwrite it", name)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdReceive(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("receive", stderr)
	path := fs.String("vault", "", "your vault file")
	in := fs.String("in", "", "read the message from this file instead of pasting it")
	outDir := fs.String("out-dir", ".", "where to save a received file")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *path}); err != nil {
		return err
	}

	var data []byte
	var err error
	if *in != "" {
		data, err = os.ReadFile(*in)
	} else {
		if consoleFor(stdin) != nil {
			fmt.Fprintln(stderr, "Paste the message, then press Ctrl-D (Ctrl-Z then Enter on Windows):")
		}
		data, err = readToEnd(stdin)
	}
	if err != nil {
		return err
	}
	msg, off, n, err := parseMessage(data)
	if err != nil {
		return err
	}

	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	return openMessage(v, msg, off, n, *outDir, stdout, stderr)
}

// parseMessage reads a message written as one line, a text block or a binary
// .oxr file, and returns it with the pad offset and number of pad bytes it needs.
func parseMessage(data []byte) ([]byte, uint64, int, error) {
	msg, err := message.Parse(string(data))
	if err != nil {
		msg = data // a binary .oxr file
	}
	off, n, err := message.Inspect(msg)
	if err != nil {
		return nil, 0, 0, errors.New("that isn't an openxor message. A message starts with oxr: or -----BEGIN OPENXOR MESSAGE-----, or is a .oxr file")
	}
	return msg, off, n, nil
}

// openMessage finds the contact whose pad msg was sealed with, checks and
// decrypts it, then erases its pad bytes and shows or saves it.
func openMessage(v *vault.Vault, msg []byte, off uint64, n int, outDir string, stdout, stderr io.Writer) error {
	alreadyRead := false
	for _, c := range v.Contacts() {
		pad, err := v.Peek(c.Name, off, n)
		switch {
		case errors.Is(err, vault.ErrAlreadyRead):
			alreadyRead = true
			continue
		case errors.Is(err, vault.ErrRange):
			continue
		case err != nil:
			return err
		}
		p, err := message.Open(msg, pad)
		clear(pad)
		if err != nil {
			continue // not from this contact
		}
		return deliver(v, c.Name, off, n, p, outDir, stdout, stderr)
	}
	if alreadyRead {
		return errors.New("this message has already been read, or it isn't for this vault. Each message opens only once: reading it erases its pad bytes, on purpose")
	}
	return errors.New("this message isn't from any of your contacts, or it was changed on the way. If you copied it, check you copied all of it, from the first character to the last")
}

// deliver erases the message's pad bytes and shows or saves it. A file is
// written first, so a full disk can't lose a message whose bytes are already gone.
func deliver(v *vault.Vault, from string, off uint64, n int, p message.Plain, outDir string, stdout, stderr io.Writer) error {
	if p.Kind == message.KindFile {
		name := filepath.Join(outDir, p.Name)
		if err := writeNew(name, p.Content); err != nil {
			return err
		}
		if err := v.Erase(from, off, n); err != nil {
			os.Remove(name)
			return err
		}
		fmt.Fprintf(stderr, "✓ From %s · not changed on the way · saved %s\n", from, name)
		return nil
	}
	if err := v.Erase(from, off, n); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "✓ From %s · not changed on the way\n", from)
	fmt.Fprintln(stdout, string(p.Content))
	fmt.Fprintln(stderr, "  Its pad bytes are now erased, so it can never be opened again, here or anywhere.")
	return nil
}

func cmdStatus(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("status", stderr)
	path := fs.String("vault", "", "your vault file")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *path}); err != nil {
		return err
	}
	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	printStatus(v, *path, stdout)
	return nil
}

func cmdForget(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("forget", stderr)
	path := fs.String("vault", "", "your vault file")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	noPreserve := fs.Bool("no-preserve", false, "emergency wipe: destroy the whole vault, without its password")
	practice := fs.Bool("practice", false, "with --no-preserve: go through every step, but delete nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *noPreserve {
		switch {
		case *yes:
			return usageError{"--no-preserve can't be used with --yes; the emergency wipe always asks you to type three words"}
		case *pwFile != "":
			return usageError{"--no-preserve doesn't need a password; leave out --password-file"}
		case fs.NArg() != 0:
			return usageError{"--no-preserve wipes the whole vault, not one contact; leave out the name"}
		}
		return wipe(*path, *practice, stdin, stderr)
	}
	if *practice {
		return usageError{"--practice only goes with --no-preserve, the emergency wipe"}
	}
	if err := need(map[string]string{"vault": *path}); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"name exactly one contact to forget"}
	}
	name := fs.Arg(0)
	if !*yes {
		c := consoleFor(stdin)
		if c == nil {
			return usageError{"use --yes to forget a contact without a terminal"}
		}
		fmt.Fprintf(stderr, "This erases both pads you share with %s. It can't be undone.\nType %s to confirm: ", name, name)
		line, err := c.readLine()
		if err != nil || strings.TrimSpace(line) != name {
			return errors.New("not confirmed; nothing was changed")
		}
	}
	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	if err := hasContact(v, name); err != nil {
		return err
	}
	if err := v.Forget(name); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "✓ Erased both pads shared with %s. Tell them, so they can forget you on their side too.\n", name)
	return nil
}
