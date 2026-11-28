// SPDX-License-Identifier: Apache-2.0

// Package cli implements the openxor command.
package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/term"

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
  openxor generate --vault YOU.oxv --name YOU --contact NAME --contact-vault NAME.oxv [--size 1GB] [--harder]
  openxor open --vault FILE
  openxor send --vault FILE --to NAME [--file FILE] [--block] [--out FILE]
  openxor receive --vault FILE [--in FILE] [--out-dir DIR]
  openxor status --vault FILE
  openxor forget --vault FILE [--yes] NAME
  openxor version

Passwords and pickup codes are typed at the terminal and never shown. For
scripts, --password-file and --new-password-file read them from a file instead.
Never put a password on the command line.

openxor is experimental and has not been independently audited.
More: https://openxor.com
`

// Run runs the openxor command with args (without the program name) and returns
// the process exit code: 0 for success, 1 for an error, 2 for a usage mistake.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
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
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "openxor %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "openxor: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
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
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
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
	f := terminal(stdin)
	if f == nil {
		return nil, usageError{"there is no terminal to type a password in; use --password-file"}
	}
	fmt.Fprint(stderr, prompt)
	pw, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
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

func openVault(path, pwFile string, stdin io.Reader, stderr io.Writer) (*vault.Vault, error) {
	info, err := vault.Inspect(path)
	if err != nil {
		return nil, err
	}
	if info.Pickup {
		return nil, fmt.Errorf("%s is still locked with its pickup code; run: openxor open --vault %s", path, path)
	}
	pw, err := readSecret(pwFile, "Password for "+filepath.Base(path)+": ", stdin, stderr)
	if err != nil {
		return nil, err
	}
	defer clear(pw)
	return vault.Open(path, pw)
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
	sizeText := fs.String("size", "1GB", "pad size for each direction, such as 40MB or 1GB")
	harder := fs.Bool("harder", false, "slower to unlock, and slower for a thief to guess")
	pwFile := fs.String("password-file", "", "read your password from this file instead of the terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *vaultPath, "name": *you, "contact": *them, "contact-vault": *themPath}); err != nil {
		return err
	}
	size, err := parseSize(*sizeText)
	if err != nil {
		return err
	}
	s := settings(*harder)

	var mine *vault.Vault
	if _, err := os.Stat(*vaultPath); err == nil {
		if mine, err = openVault(*vaultPath, *pwFile, stdin, stderr); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		pw, err := newSecret(*pwFile, "a password for your vault", stdin, stderr)
		if err != nil {
			return err
		}
		mine, err = vault.Create(*vaultPath, pw, s, false)
		clear(pw)
		if err != nil {
			return err
		}
	} else {
		return err
	}
	defer mine.Close()

	code, err := words.PickupCode()
	if err != nil {
		return err
	}
	theirs, err := vault.Create(*themPath, []byte(code), s, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Writing %s of pad in each direction to both vaults…\n", humanSize(size))
	if err := vault.MakePair(mine, theirs, *them, *you, size, size, rand.Reader, 0); err != nil {
		theirs.Close()
		os.Remove(*themPath)
		return err
	}
	if err := theirs.Close(); err != nil {
		return err
	}

	fmt.Fprintf(stderr, `✓ Generated a pair of vaults with matching pads, %s in each direction,
  checked byte for byte. In %s you are %q; in your vault they are %q.
  Randomness: this computer's standard generator, so these pads are not yet P = NP-proof.

Next:
  1. Give %s to %s in person, or post it in a tamper-evident bag.
  2. Tell them the pickup code below separately: out loud or in a phone call,
     never in the same parcel or message as the vault.
  3. They run: openxor open --vault %s

Pickup code (shown once):
`, humanSize(size), filepath.Base(*themPath), *you, *them, *themPath, *them, filepath.Base(*themPath))
	fmt.Fprintln(stdout, code)
	return nil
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
	info, err := vault.Inspect(*path)
	if err != nil {
		return err
	}
	if !info.Pickup {
		v, err := openVault(*path, *pwFile, stdin, stderr)
		if err != nil {
			return err
		}
		defer v.Close()
		printStatus(v, *path, stdout)
		return nil
	}

	how := *arrived
	if how == "" {
		if how, err = askArrival(stdin, stderr); err != nil {
			return err
		}
	}
	if how != "in-person" && how != "post" && how != "internet" {
		return usageError{"--arrived must be in-person, post or internet"}
	}
	code, err := readSecret(*pwFile, "Pickup code: ", stdin, stderr)
	if err != nil {
		return err
	}
	v, err := vault.Open(*path, []byte(words.Normalize(string(code))))
	clear(code)
	if err != nil {
		return err
	}
	defer v.Close()
	pw, err := newSecret(*newPwFile, "your own password for this vault", stdin, stderr)
	if err != nil {
		return err
	}
	err = v.ChangePassword(pw, info.Settings)
	clear(pw)
	if err != nil {
		return err
	}
	if how == "internet" {
		for _, c := range v.Contacts() {
			if err := v.SetFlags(c.Name, c.Flags|vault.SentOverNetwork); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(stderr, "✓ The pickup code no longer works. Only your password opens this vault now.")
	printStatus(v, *path, stdout)
	return nil
}

func askArrival(stdin io.Reader, stderr io.Writer) (string, error) {
	if terminal(stdin) == nil {
		return "", usageError{"use --arrived to say how the vault reached you: in-person, post or internet"}
	}
	fmt.Fprint(stderr, "How did this vault reach you?\n  1) handed over in person\n  2) by post or courier\n  3) over the internet\n> ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(line) {
	case "1":
		return "in-person", nil
	case "2":
		return "post", nil
	case "3":
		return "internet", nil
	}
	return "", usageError{"please answer 1, 2 or 3"}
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

	var p message.Plain
	if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		p = message.Plain{Kind: message.KindFile, Name: filepath.Base(*file), Content: data}
		if _, err := message.Need(p); err != nil {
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
		if terminal(stdin) != nil {
			fmt.Fprintln(stderr, "Type your message, then press Ctrl-D (Ctrl-Z then Enter on Windows):")
		}
		data, err := io.ReadAll(stdin)
		if err != nil {
			return err
		}
		text := strings.TrimRight(string(data), "\r\n")
		if text == "" {
			return usageError{"there is nothing to send"}
		}
		p = message.Plain{Kind: message.KindText, Content: []byte(text)}
	}
	n, err := message.Need(p)
	if err != nil {
		return err
	}
	off, pad, err := v.Take(*to, n)
	if err != nil {
		return err
	}
	msg, err := message.Seal(p, off, pad)
	clear(pad)
	if err != nil {
		return err
	}

	switch {
	case p.Kind == message.KindFile || *out != "":
		name := *out
		if name == "" {
			name = fmt.Sprintf("msg-%012x.oxr", off)
		}
		data := msg
		if p.Kind == message.KindText {
			data = []byte(message.Line(msg) + "\n")
			if *block {
				data = []byte(message.Block(msg))
			}
		}
		if err := writeNew(name, data); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Saved %s. Send it any way you like; only %s's vault can open it.\n", name, *to)
	case *block:
		fmt.Fprint(stdout, message.Block(msg))
	default:
		fmt.Fprintln(stdout, message.Line(msg))
	}
	fmt.Fprintf(stderr, "✓ %d pad bytes used, and already erased from your vault.\n", n)
	return nil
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
		return fmt.Errorf("this vault has no contacts yet; run openxor generate first")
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
		if terminal(stdin) != nil {
			fmt.Fprintln(stderr, "Paste the message, then press Ctrl-D (Ctrl-Z then Enter on Windows):")
		}
		data, err = io.ReadAll(stdin)
	}
	if err != nil {
		return err
	}
	msg, err := message.Parse(string(data))
	if err != nil {
		msg = data // a binary .oxr file
	}
	off, n, err := message.Inspect(msg)
	if err != nil {
		return errors.New("that isn't an openxor message")
	}

	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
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
		return deliver(v, c.Name, off, n, p, *outDir, stdout, stderr)
	}
	if alreadyRead {
		return errors.New("this message has already been read, or it isn't for this vault")
	}
	return errors.New("this message isn't from any of your contacts, or it was changed on the way")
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := need(map[string]string{"vault": *path}); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"name exactly one contact to forget"}
	}
	name := fs.Arg(0)
	if !*yes {
		if terminal(stdin) == nil {
			return usageError{"use --yes to forget a contact without a terminal"}
		}
		fmt.Fprintf(stderr, "This erases both pads you share with %s. It can't be undone.\nType %s to confirm: ", name, name)
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(line) != name {
			return errors.New("not confirmed; nothing was changed")
		}
	}
	v, err := openVault(*path, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	if err := v.Forget(name); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "✓ Erased both pads shared with %s. Tell them, so they can forget you on their side too.\n", name)
	return nil
}
