// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"openxor.com/internal/words"
	"openxor.com/vault"
)

// wipeWords picks the three words a person types to confirm an emergency
// wipe. They are new every time, so a habit, a stray key press or a script
// can't confirm it. Tests replace it.
var wipeWords = func() (string, error) { return words.Random(3) }

const wipeIntro = `
Emergency wipe of the vault %s (%s), in %s

This destroys the key that unlocks the vault, without needing its password.
Afterwards nothing in it can be read again, by anyone, including you: not the
pads, not the contacts, not any unread messages. It can't be undone.
`

const wiped = `✓ Wiped %s. Both locked copies of the key that unlocks it were overwritten
  with random bytes, and openxor read them back to check. Nothing in this vault
  can be read again, by anyone, including you. The file is still there, but
  nobody can unlock it; you can delete it.
`

const practiceDone = `This is where a real wipe would overwrite the key that unlocks %s.

PRACTICE FINISHED: nothing was deleted. %s is unchanged and still opens just
as before. To wipe it for real, run the same command without --practice.
`

const wipeLimits = `
What a wipe can't reach:
  - Copies. A copy of this vault made before the wipe, on another drive or in
    a backup, is unaffected and still opens with the password.
  - Flash memory. A USB stick, SSD or SD card can keep an old copy of the
    vault's header, which holds the locked key, in spare memory that a
    forensics lab might read. They would still need the password, or a fast
    P = NP method. Physically destroying the drive is the only complete answer.
`

const wipeNext = `
Next: tell your contacts, in person or by phone, to run openxor forget with
your name, so they stop using the pads they share with you.
`

// wipe is the emergency wipe, openxor forget --no-preserve (white paper
// section 8.8). It runs only at a terminal; names the vault; asks for three
// random words; counts down three seconds, which any key cancels; then
// destroys the vault's key with vault.Destroy. No password is needed. With
// practice, it does all of this except destroying the key.
func wipe(path string, practice bool, stdin io.Reader, stderr io.Writer) error {
	c := consoleFor(stdin)
	if c == nil {
		return usageError{"the emergency wipe only runs at a terminal, typed in by you, so that a script or a pasted command can't start it"}
	}
	if practice {
		fmt.Fprintln(stderr, "PRACTICE RUN: this goes through every step of the emergency wipe, but nothing will be deleted.")
	}
	if path == "" {
		var err error
		if path, err = wipeChoose(c, stderr); err != nil {
			return err
		}
	}
	if _, err := vault.Inspect(path); err != nil {
		return explainVault(err, path)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	// The wipe writes to the file, so find out now, before the words and the
	// countdown, if it can't: a practice run then shows the problem too.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("openxor can't write to %s (%v), so it can't wipe it, and nothing was deleted. Check that the drive and the file aren't read-only", path, err)
	}
	f.Close()
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	name := filepath.Base(abs)
	fmt.Fprintf(stderr, wipeIntro, name, humanSize(uint64(st.Size())), filepath.Dir(abs))

	want, err := wipeWords()
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "\nTo go ahead, type these three words, then press Enter:\n  %s\n> ", want)
	typed, err := c.readLine()
	if err != nil {
		return errors.New("nothing was typed, so nothing was deleted")
	}
	if !slices.Equal(strings.Fields(typed), strings.Fields(want)) {
		return errors.New("those words don't match, so nothing was deleted. To start again, run the same command; it shows three new words")
	}

	fmt.Fprintln(stderr, "\nLast chance: press any key to cancel.")
	cancelled, err := countdown(c, stderr)
	fmt.Fprintln(stderr)
	switch {
	case err != nil:
		return fmt.Errorf("the countdown couldn't start on this terminal (%v), so nothing was deleted", err)
	case cancelled:
		return errors.New("cancelled, so nothing was deleted")
	}

	if practice {
		fmt.Fprintf(stderr, practiceDone, name, name)
		fmt.Fprint(stderr, wipeLimits)
		return nil
	}
	if err := vault.Destroy(path); err != nil {
		return fmt.Errorf("the wipe may not have finished (%v). Run it again, and until it says it has wiped the vault, assume the vault can still be unlocked", err)
	}
	fmt.Fprintf(stderr, wiped, name)
	fmt.Fprint(stderr, wipeLimits)
	fmt.Fprint(stderr, wipeNext)
	return nil
}

// countdown gives three seconds to change one's mind. It shows 3, 2, 1 and
// reports cancelled if any key is pressed meanwhile. The terminal is always
// put back as it was.
func countdown(c console, stderr io.Writer) (bool, error) {
	pressed, restore, err := c.keys()
	if err != nil {
		return false, err
	}
	defer restore()
	fmt.Fprint(stderr, "Wiping in")
	for left := 3; left > 0; left-- {
		fmt.Fprintf(stderr, " %d…", left)
		select {
		case <-pressed:
			return true, nil
		case <-c.after(time.Second):
		}
	}
	return false, nil
}

// wipeChoose names the vault to wipe when --vault isn't given: the only one
// in the current folder, or the one the person picks.
func wipeChoose(c console, stderr io.Writer) (string, error) {
	found, err := vaultsHere()
	if err != nil {
		return "", err
	}
	switch len(found) {
	case 0:
		return "", usageError{"there's no vault (.oxv file) in this folder; name the one to wipe with --vault FILE"}
	case 1:
		return found[0], nil
	}
	i, err := choose(c, stderr, "There's more than one vault in this folder. Which one do you want to wipe?", found)
	if err != nil {
		return "", errors.New("no vault was chosen, so nothing was deleted")
	}
	return found[i], nil
}
