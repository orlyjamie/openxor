// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"openxor.com/message"
	"openxor.com/vault"
)

const auditNote = "Experimental software that has not been independently audited."

// errBack returns from a question to the list before it, without an error.
var errBack = errors.New("back")

// menu is what openxor does when it runs on its own at a terminal. It picks
// and unlocks a vault, then offers each task in turn, asking for every value
// the task needs. Each task runs the same code as the matching command.
type menu struct {
	c      console
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	path   string
	v      *vault.Vault
	s      vault.Settings
}

func runMenu(stdin io.Reader, stdout, stderr io.Writer) error {
	m := &menu{c: consoleFor(stdin), stdin: stdin, stdout: stdout, stderr: stderr}
	banner(stdout)
	fmt.Fprintln(stdout, auditNote)
	err := m.pickVault()
	if err == nil {
		err = m.loop()
	}
	if m.v != nil {
		if cerr := m.v.Close(); err == nil || errors.Is(err, errQuit) {
			err = cerr
		}
		fmt.Fprintf(stderr, "\n✓ Closed %s and cleared its key from memory.\n", m.path)
	}
	if errors.Is(err, errQuit) {
		return nil
	}
	return err
}

// vaultsHere lists the vault files (.oxv) in the current folder.
func vaultsHere() ([]string, error) {
	found, err := filepath.Glob("*.oxv")
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(found, func(name string) bool {
		st, err := os.Stat(name)
		return err != nil || st.IsDir()
	}), nil
}

// pickVault asks which vault to use, from the ones in the current folder or
// a typed path, and unlocks it. It can also generate a new pair of vaults, and
// scramble or unscramble, which need no vault.
func (m *menu) pickVault() error {
	for {
		found, err := vaultsHere()
		if err != nil {
			return err
		}
		here, _ := os.Getwd()
		title := fmt.Sprintf("Which vault do you want to open? These are in this folder, %s:", here)
		if len(found) == 0 {
			title = fmt.Sprintf("There's no vault in this folder (%s) yet.\nA vault is the locked file, ending in .oxv, that holds your pads.", here)
		}
		options := append(slices.Clone(found),
			"generate a new pair of vaults: one for you, one for a contact (start here if you're new)",
			"a vault in another folder",
			"scramble a file or folder into shards (no vault needed)",
			"unscramble: rebuild a file from its shards",
			"quit",
		)
		i, err := choose(m.c, m.stderr, title, options)
		if err != nil {
			return err
		}
		var path string
		switch i - len(found) {
		case 0:
			err = m.generateFirst()
			if err == nil || errors.Is(err, errQuit) {
				return err
			}
			if !errors.Is(err, errBack) {
				report(err, m.stderr)
			}
			continue
		case 1:
			typed, err := ask(m.c, m.stderr, "Where is your vault? Type its path, or drag the file into this window, then press Enter:\n> ")
			if err != nil {
				return err
			}
			if path = cleanPath(typed); path == "" {
				continue
			}
		case 2, 3:
			if i-len(found) == 2 {
				err = m.scramble()
			} else {
				err = m.unscramble()
			}
			if errors.Is(err, errQuit) {
				return err
			}
			if err != nil && !errors.Is(err, errBack) {
				report(err, m.stderr)
			}
			continue
		case 4:
			return errQuit
		default:
			path = found[i]
		}
		err = m.unlock(path)
		if err == nil || errors.Is(err, errQuit) {
			return err
		}
		if !errors.Is(err, errBack) {
			report(err, m.stderr)
		}
	}
}

// unlock opens the vault at path: with its password, allowing three tries,
// or, for a vault still locked with its pickup code, by opening it for the
// first time as openxor open does.
func (m *menu) unlock(path string) error {
	info, err := inspect(path)
	if err != nil {
		return err
	}
	var v *vault.Vault
	if info.Pickup {
		v, err = m.firstOpen(path, info)
	} else {
		v, err = m.withPassword(path)
	}
	if err != nil {
		return err
	}
	m.v, m.path, m.s = v, path, settings(info.Settings == vault.Harder)
	fmt.Fprintf(m.stderr, "✓ Unlocked %s.\n", path)
	printStatus(v, path, m.stdout)
	return nil
}

func (m *menu) withPassword(path string) (*vault.Vault, error) {
	for try := 1; ; try++ {
		v, err := openVault(path, "", m.stdin, m.stderr)
		if !errors.Is(err, vault.ErrPassword) || try == 3 {
			return v, err
		}
		fmt.Fprintln(m.stderr, "That password doesn't unlock it. Passwords are case-sensitive, so check Caps Lock, then try again.")
	}
}

func (m *menu) firstOpen(path string, info vault.Info) (*vault.Vault, error) {
	title := fmt.Sprintf("%s is still locked with its pickup code, so it hasn't been opened yet.\nIf you made it for a contact, don't open it: give it to them.", path)
	i, err := choose(m.c, m.stderr, title, []string{
		"it's mine: open it for the first time and choose my own password",
		"go back",
	})
	if err != nil {
		return nil, err
	}
	if i == 1 {
		return nil, errBack
	}
	how, err := askArrival(m.stdin, m.stderr)
	if err != nil {
		return nil, err
	}
	for try := 1; ; try++ {
		v, err := firstOpen(path, info, how, "", "", m.stdin, m.stderr)
		if !errors.Is(err, vault.ErrPassword) || try == 3 {
			return v, err
		}
		report(err, m.stderr)
		fmt.Fprintln(m.stderr, "Try again.")
	}
}

// loop offers the tasks until the person quits.
func (m *menu) loop() error {
	for {
		i, err := choose(m.c, m.stderr, "What would you like to do?", []string{
			"Send a message or file",
			"Read a message",
			"Generate a pair of vaults: add a contact",
			"Status: how much pad is left for each contact",
			"Quit and lock the vault",
		})
		if err != nil {
			return err
		}
		switch i {
		case 0:
			err = m.send()
		case 1:
			err = m.receive()
		case 2:
			err = m.generate()
		case 3:
			printStatus(m.v, m.path, m.stdout)
		case 4:
			return nil
		}
		if errors.Is(err, errQuit) {
			return err
		}
		if err != nil && !errors.Is(err, errBack) {
			report(err, m.stderr)
		}
	}
}

func (m *menu) send() error {
	to, err := m.pickContact()
	if err != nil {
		return err
	}
	kind, err := choose(m.c, m.stderr, "What do you want to send?", []string{"a message you type here", "a file"})
	if err != nil {
		return err
	}
	if kind == 1 {
		typed, err := ask(m.c, m.stderr, "Which file? Type its path, or drag the file into this window, then press Enter:\n> ")
		if err != nil {
			return err
		}
		p, err := readFilePlain(cleanPath(typed))
		if err != nil {
			return err
		}
		return sendPlain(m.v, to, p, delivery{}, m.stdout, m.stderr)
	}

	fmt.Fprintln(m.stderr, "Type your message. To finish, press Enter on an empty line.")
	var lines []string
	err = m.c.readLines(func(line string) bool {
		if strings.TrimSpace(line) == "" {
			return false
		}
		lines = append(lines, line)
		return true
	})
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(lines) == 0 {
		return errors.New("nothing was typed, so nothing was sent")
	}
	how, err := choose(m.c, m.stderr, "How will you send it?", []string{
		"in a chat or a post: one line of text",
		"by email: a block of text",
		"as a file to attach: saved in this folder",
	})
	if err != nil {
		return err
	}
	p := message.Plain{Kind: message.KindText, Content: []byte(strings.Join(lines, "\n"))}
	return sendPlain(m.v, to, p, delivery{block: how == 1, save: how == 2}, m.stdout, m.stderr)
}

// pickContact asks who to send to, unless there is only one contact.
func (m *menu) pickContact() (string, error) {
	cs := m.v.Contacts()
	switch len(cs) {
	case 0:
		return "", errors.New(`this vault has no contacts yet. Choose "Generate a pair of vaults" first, to make pads with someone`)
	case 1:
		fmt.Fprintf(m.stderr, "Sending to %s, your only contact: %s of pad left.\n", cs[0].Name, humanSize(cs[0].SendLeft))
		return cs[0].Name, nil
	}
	options := make([]string, len(cs))
	for i, c := range cs {
		options[i] = fmt.Sprintf("%s: %s of pad left", c.Name, humanSize(c.SendLeft))
	}
	i, err := choose(m.c, m.stderr, "Who do you want to send it to?", options)
	if err != nil {
		return "", err
	}
	return cs[i].Name, nil
}

func (m *menu) receive() error {
	fmt.Fprintln(m.stderr, `
Paste the message, then press Enter on an empty line. A message starts with
oxr: or -----BEGIN OPENXOR MESSAGE-----. For a message file (.oxr), type its
path or drag the file into this window instead, then press Enter.`)
	data, err := m.readPasted()
	if err != nil {
		return err
	}
	msg, off, n, err := parseMessage(data)
	if err != nil {
		return err
	}
	return openMessage(m.v, msg, off, n, ".", m.stdout, m.stderr)
}

// readPasted reads a pasted message, up to an empty line or the end of a
// block, or reads the message file whose path is typed instead.
func (m *menu) readPasted() ([]byte, error) {
	var lines []string
	var path string
	err := m.c.readLines(func(line string) bool {
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			return len(lines) == 0 // an empty line ends the message once it has begun
		case len(lines) == 0 && !strings.HasPrefix(t, message.LinePrefix) && !strings.HasPrefix(t, "-----BEGIN"):
			path = t
			return false
		}
		lines = append(lines, t)
		return !strings.HasPrefix(t, "-----END")
	})
	switch {
	case path != "":
		return readMessageFile(cleanPath(path))
	case errors.Is(err, io.EOF) && len(lines) == 0:
		return nil, errQuit
	case err != nil && !errors.Is(err, io.EOF):
		return nil, err
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func readMessageFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there's no file at %s, and that isn't a message: a message starts with oxr: or -----BEGIN OPENXOR MESSAGE-----", path)
	}
	return data, err
}

// generate generates a pair of vaults from the menu: it adds pads for a new
// contact to the open vault and makes their vault, as openxor generate does.
func (m *menu) generate() error {
	fmt.Fprintln(m.stderr, "\nThis generates a pair of vaults with matching pads: it adds the pads to your\nvault, and makes a new vault for your contact to take away.")
	them, err := m.askName("Your contact's name: ")
	if err != nil {
		return err
	}
	for _, c := range m.v.Contacts() {
		if c.Name == them {
			return fmt.Errorf("your vault already has a contact called %q; choose a different name for this pair, such as %q", them, them+"-2")
		}
	}
	base := filepath.Base(m.path)
	you, err := askDefault(m.c, m.stderr, fmt.Sprintf("Your name, as %s will see it", them), strings.TrimSuffix(base, filepath.Ext(base)))
	if err != nil {
		return err
	}
	themPath, err := m.askNewFile(fmt.Sprintf("Where to save %s's vault", them), filepath.Join(filepath.Dir(m.path), fileName(them)))
	if err != nil {
		return err
	}
	rnd, err := m.randomness()
	if err != nil {
		return err
	}
	size, err := m.askSize(rnd)
	if err != nil {
		return err
	}
	return makePair(pairPlan{mine: m.v, minePath: m.path, you: you, them: them, themPath: themPath, size: size, s: m.s, rnd: rnd}, m.stdout, m.stderr)
}

// generateFirst generates a pair of vaults for someone who has no vault yet:
// their own, locked with a new password, and their contact's.
func (m *menu) generateFirst() error {
	fmt.Fprintln(m.stderr, "\nThis generates a pair of vaults with matching pads: one for you, and one for\nyour contact to take away.")
	you, err := m.askName("Your name, as your contact will see it: ")
	if err != nil {
		return err
	}
	them, err := m.askName("Your contact's name: ")
	if err != nil {
		return err
	}
	if them == you {
		return errors.New("you and your contact need different names")
	}
	minePath, err := m.askNewFile("Where to save your vault", fileName(you))
	if err != nil {
		return err
	}
	themPath, err := m.askNewFile(fmt.Sprintf("Where to save %s's vault", them), filepath.Join(filepath.Dir(minePath), fileName(them)))
	if err != nil {
		return err
	}
	if filepath.Clean(themPath) == filepath.Clean(minePath) {
		return errors.New("the two vaults need different file names")
	}
	rnd, err := m.randomness()
	if err != nil {
		return err
	}
	size, err := m.askSize(rnd)
	if err != nil {
		return err
	}
	s := settings(false)
	mine, made, err := openOrCreate(minePath, "", s, m.stdin, m.stderr)
	if err != nil {
		return err
	}
	if err := makePair(pairPlan{mine: mine, minePath: minePath, madeMine: made, you: you, them: them, themPath: themPath, size: size, s: s, rnd: rnd}, m.stdout, m.stderr); err != nil {
		mine.Close()
		return err
	}
	m.v, m.path, m.s = mine, minePath, s
	fmt.Fprintln(m.stderr)
	printStatus(mine, minePath, m.stdout)
	return nil
}

func (m *menu) askName(prompt string) (string, error) {
	for {
		name, err := ask(m.c, m.stderr, prompt)
		if err != nil || name != "" {
			return name, err
		}
	}
}

// askNewFile asks where to save a new vault, offering def, and asks again if
// a file is already there. A folder, such as a USB stick dragged into the
// window, gets the vault inside it, with def's file name.
func (m *menu) askNewFile(prompt, def string) (string, error) {
	for {
		typed, err := askDefault(m.c, m.stderr, prompt, def)
		if err != nil {
			return "", err
		}
		path := cleanPath(typed)
		if path == "" {
			continue
		}
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			path = filepath.Join(path, filepath.Base(def))
		} else if filepath.Ext(path) == "" {
			path += ".oxv"
		}
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(m.stderr, "%s already exists, and openxor won't overwrite it. Choose another name.\n", path)
			continue
		}
		return path, nil
	}
}

// randomness finds the hardware randomness to make pads from, as openxor
// generate does. If there is none, it asks whether to use the standard
// randomness alone.
func (m *menu) randomness() (padRandomness, error) {
	fmt.Fprintln(m.stderr)
	rnd, err := findRandomness("", m.stderr)
	if err != nil || rnd.hasHardware() {
		return rnd, err
	}
	i, err := choose(m.c, m.stderr, "openxor found no hardware randomness here that it can use. Pads made from this\n"+
		"computer's standard randomness alone aren't P = NP-proof: it stretches a short\n"+
		"secret seed, and a fast P = NP method could work the seed out from one message\n"+
		"you send and rebuild the whole pad. To use a USB random number generator, quit\n"+
		"and run openxor generate with --rng.", []string{
		"make them anyway, labelled \"standard randomness: not P = NP-proof\"",
		"go back",
	})
	if err != nil {
		return rnd, err
	}
	if i == 1 {
		return rnd, errBack
	}
	return rnd, nil
}

// askSize asks how much pad to make for each direction, suggesting a size
// that takes about 10 minutes here, and says how long the size chosen takes.
func (m *menu) askSize(rnd padRandomness) (uint64, error) {
	def := defaultSize(rnd.speed)
	say(m.stderr, fmt.Sprintf("How much pad for each direction? Every byte sent uses one byte of pad. "+
		"%s takes %s to make here, and covers about %s short messages each way, of up to 100 characters each. "+
		"Each vault needs twice the size you choose, for the pad each way.",
		humanSize(def), roughly(rnd.takes(def)), approx(def/shortMessage())))
	for {
		typed, err := askDefault(m.c, m.stderr, "Pad size", sizeText(def))
		if err != nil {
			return 0, err
		}
		size, err := parseSize(typed)
		if err == nil {
			say(m.stderr, fmt.Sprintf("Making %s of pad in each direction takes %s here.", humanSize(size), roughly(rnd.takes(size))))
			return size, nil
		}
		report(err, m.stderr)
	}
}

// fileName suggests a vault file name for a person's name.
func fileName(name string) string {
	safe := strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '-'
		}
		return r
	}, strings.ToLower(name))
	return safe + ".oxv"
}

// cleanPath tidies a typed or dragged-in file path: it removes surrounding
// spaces and quotes, and the backslashes that macOS and Linux terminals put
// before spaces, and expands ~ to the home folder.
func cleanPath(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	} else if runtime.GOOS != "windows" && strings.Contains(s, `\`) {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return expandHome(s)
}

// expandHome expands ~ at the start of a path to the home folder.
func expandHome(s string) string {
	if s == "~" || strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, s[1:])
		}
	}
	return s
}
