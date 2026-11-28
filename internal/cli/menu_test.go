// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"openxor.com/vault"
)

const jamiePW = "jamie's long password"

const samPW = "sam's own password"

// script is a console that types prepared answers, one per line, for tests.
// keyAt makes a key press arrive during that second of a countdown (1, 2 or
// 3); 0 means no key is pressed.
type script struct {
	in       *bufio.Reader
	keyAt    int
	ticks    int
	pressed  chan struct{}
	restored int
}

func newScript(lines ...string) *script {
	return &script{in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n"))}
}

func (s *script) Read(p []byte) (int, error) { return s.in.Read(p) }

func (s *script) readLine() (string, error) {
	line, err := s.in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (s *script) readLines(more func(line string) bool) error {
	return eachLine(s.readLine, more)
}

func (s *script) readHidden() ([]byte, error) {
	line, err := s.readLine()
	return []byte(line), err
}

func (s *script) keys() (<-chan struct{}, func(), error) {
	s.pressed = make(chan struct{}, 1)
	return s.pressed, func() { s.restored++ }, nil
}

func (s *script) after(time.Duration) <-chan time.Time {
	s.ticks++
	if s.ticks == s.keyAt {
		s.pressed <- struct{}{}
		return nil // never fires, so the key press wins
	}
	c := make(chan time.Time, 1)
	c <- time.Now()
	return c
}

func runScript(t *testing.T, s *script, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, s, &out, &errOut)
	return out.String(), errOut.String(), code
}

// newPair generates a pair of vaults, jamie.oxv and sam.oxv, in a new folder
// with the commands, without opening Sam's. It returns the folder and the
// pickup code.
func newPair(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", jamiePW+"\n")
	out, errOut, code := run(t, "", "generate", "--vault", filepath.Join(dir, "jamie.oxv"), "--name", "jamie", "--contact", "sam",
		"--contact-vault", filepath.Join(dir, "sam.oxv"), "--size", "64KB", "--password-file", pw)
	if code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	return dir, strings.TrimSpace(out)
}

// setUpPair is newPair with Sam's vault opened, so both vaults have a password.
func setUpPair(t *testing.T) string {
	t.Helper()
	dir, pickup := newPair(t)
	codeFile := writeFile(t, dir, "pickup", pickup+"\n")
	pw := writeFile(t, dir, "sam.pw", samPW+"\n")
	if _, errOut, code := run(t, "", "open", "--vault", filepath.Join(dir, "sam.oxv"), "--password-file", codeFile, "--new-password-file", pw, "--arrived", "in-person"); code != 0 {
		t.Fatalf("open: %s", errOut)
	}
	return dir
}

// pickupFrom finds the pickup code in a command's output.
func pickupFrom(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if looksLikePickupCode(line) {
			return line
		}
	}
	return ""
}

// lineStarting returns the first line of out that starts with prefix.
func lineStarting(out, prefix string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

func opens(path, password string) bool {
	v, err := vault.Open(path, []byte(password))
	if err != nil {
		return false
	}
	v.Close()
	return true
}

func TestMenuNewUser(t *testing.T) {
	t.Chdir(t.TempDir())
	// Generate a new pair (1): names, the suggested file names, a small pad,
	// a new password twice. Then status (4) and quit (5).
	s := newScript("1", "jamie", "sam", "", "", "64KB", jamiePW, jamiePW, "4", "5")
	out, errOut, code := runScript(t, s)
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if first, _, _ := strings.Cut(out, "\n"); first != versionLine() {
		t.Errorf("without a terminal for the logo, the menu should start with the version line, got %q", first)
	}
	if !strings.Contains(out, auditNote) {
		t.Errorf("the menu should say openxor is unaudited:\n%s", out)
	}
	if !strings.Contains(errOut, "There's no vault in this folder") {
		t.Errorf("the menu should say there's no vault yet:\n%s", errOut)
	}
	if pickupFrom(out) == "" {
		t.Errorf("no pickup code shown:\n%s", out)
	}
	if !strings.Contains(out, "sam: 64.0 KB of 64.0 KB left for sending") {
		t.Errorf("status should show the new contact:\n%s", out)
	}
	if !strings.Contains(errOut, "Closed jamie.oxv") {
		t.Errorf("quitting should close the vault:\n%s", errOut)
	}
	if info, err := vault.Inspect("sam.oxv"); err != nil || !info.Pickup {
		t.Errorf("sam.oxv should be locked with a pickup code: %+v, %v", info, err)
	}
	if !opens("jamie.oxv", jamiePW) {
		t.Error("jamie.oxv doesn't open with the password chosen in the menu")
	}
}

func TestMenuSendAndRead(t *testing.T) {
	t.Chdir(setUpPair(t))

	// Jamie: open jamie.oxv (1), send (1) a typed message (1) of two lines,
	// end it with an empty line, send it as one line (1), then quit (5).
	out, errOut, code := runScript(t, newScript("1", jamiePW, "1", "1", "Come with me", "if you want to live", "", "1", "5"))
	if code != 0 {
		t.Fatalf("Jamie's menu: code %d\n%s", code, errOut)
	}
	if !strings.Contains(out, "Vault jamie.oxv") || !strings.Contains(out, "sam: 64.0 KB") {
		t.Errorf("unlocking should show each contact and the pad left:\n%s", out)
	}
	if strings.Contains(strings.ToLower(errOut), "wipe") || strings.Contains(errOut, "no-preserve") {
		t.Errorf("the menu must never offer the emergency wipe:\n%s", errOut)
	}
	line := lineStarting(out, "oxr:")
	if line == "" {
		t.Fatalf("no message line in the output:\n%s", out)
	}

	// Sam: open sam.oxv (2), read (2) the pasted line, then read it again,
	// which must fail without ending the menu, then quit (5).
	out, errOut, code = runScript(t, newScript("2", samPW, "2", line, "", "2", line, "", "5"))
	if code != 0 {
		t.Fatalf("Sam's menu: code %d\n%s", code, errOut)
	}
	if !strings.Contains(out, "Come with me\nif you want to live\n") || !strings.Contains(errOut, "From jamie") {
		t.Errorf("Sam should read Jamie's message:\nstdout:\n%s\nstderr:\n%s", out, errOut)
	}
	if !strings.Contains(errOut, "already been read") {
		t.Errorf("reading the message twice should fail:\n%s", errOut)
	}
}

func TestMenuBlockAndFile(t *testing.T) {
	dir := setUpPair(t)
	t.Chdir(dir)

	// A typed message sent as a block for email (2), pasted back in by Sam.
	out, errOut, code := runScript(t, newScript("1", jamiePW, "1", "1", "I'll be back", "", "2", "5"))
	if code != 0 || !strings.Contains(out, "-----BEGIN OPENXOR MESSAGE-----") {
		t.Fatalf("send a block: code %d\n%s\n%s", code, out, errOut)
	}
	_, block, _ := strings.Cut(out, "-----BEGIN")
	block, _, _ = strings.Cut(block, "-----END OPENXOR MESSAGE-----")
	lines := strings.Split("-----BEGIN"+block+"-----END OPENXOR MESSAGE-----", "\n")
	answers := append([]string{"2", samPW, "2"}, lines...)
	out, errOut, code = runScript(t, newScript(append(answers, "5")...))
	if code != 0 || !strings.Contains(out, "I'll be back\n") {
		t.Fatalf("read a block: code %d\n%s\n%s", code, out, errOut)
	}

	// A file, typed as a path in quotes; Sam types the path of the saved message.
	if err := os.Mkdir("src", 0o700); err != nil {
		t.Fatal(err)
	}
	doc := writeFile(t, "src", "report.pdf", "pretend this is a PDF\x00\x01")
	if _, errOut, code := runScript(t, newScript("1", jamiePW, "1", "2", `"`+doc+`"`, "5")); code != 0 {
		t.Fatalf("send a file: code %d\n%s", code, errOut)
	}
	msgs, _ := filepath.Glob("msg-*.oxr")
	if len(msgs) != 1 {
		t.Fatalf("expected one saved message file, found %v", msgs)
	}
	if _, errOut, code := runScript(t, newScript("2", samPW, "2", filepath.Join(dir, msgs[0]), "5")); code != 0 || !strings.Contains(errOut, "saved report.pdf") {
		t.Fatalf("read a file: code %d\n%s", code, errOut)
	}
	if b, err := os.ReadFile("report.pdf"); err != nil || string(b) != "pretend this is a PDF\x00\x01" {
		t.Fatalf("received file: %q, %v", b, err)
	}
}

func TestMenuFirstOpen(t *testing.T) {
	dir, pickup := newPair(t)
	t.Chdir(dir)
	// Open sam.oxv (2), say it's mine (1) and came over the internet (3).
	// A wrong pickup code is explained and asked for again; the right one is
	// accepted however it is typed. Then a new password twice, and quit (5).
	typed := "  " + strings.ToUpper(pickup) + " "
	out, errOut, code := runScript(t, newScript("2", "1", "3", "tango vortex lilac pebble 17", typed, samPW, samPW, "5"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "four words and a number") || strings.Contains(errOut, "vortex") {
		t.Errorf("a wrong pickup code should be explained, without repeating it:\n%s", errOut)
	}
	if !strings.Contains(out, "jamie") || !strings.Contains(out, "travelled over the internet") {
		t.Errorf("status after the first opening should show the contact and the internet label:\n%s", out)
	}
	if !opens("sam.oxv", samPW) || opens("sam.oxv", pickup) {
		t.Error("after the first opening only Sam's own password should open the vault")
	}
}

func TestMenuContactVaultGoBack(t *testing.T) {
	dir, pickup := newPair(t)
	t.Chdir(dir)
	// Jamie picks sam.oxv (2) by mistake, goes back (2), then quits (q).
	_, errOut, code := runScript(t, newScript("2", "2", "q"))
	if code != 0 || !strings.Contains(errOut, "If you made it for a contact, don't open it") {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if !opens("sam.oxv", pickup) {
		t.Error("going back must leave the contact's vault locked with its pickup code")
	}
}

func TestMenuWrongPassword(t *testing.T) {
	t.Chdir(setUpPair(t))
	// Three wrong passwords lead back to the list of vaults; then the right
	// one, and quit (5).
	_, errOut, code := runScript(t, newScript("1", "nope one", "nope two", "nope three", "1", jamiePW, "5"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if strings.Count(errOut, "doesn't unlock") != 3 || !strings.Contains(errOut, "Caps Lock") {
		t.Errorf("each wrong password should be explained:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Unlocked jamie.oxv") {
		t.Errorf("the right password should unlock the vault:\n%s", errOut)
	}
}

func TestMenuGenerate(t *testing.T) {
	t.Chdir(setUpPair(t))
	// Generate (3) for a new contact, Alex, with the suggested name and file
	// and a small pad; a bad size is asked for again. Then status (4), quit (5).
	out, errOut, code := runScript(t, newScript("1", jamiePW, "3", "alex", "", "", "lots", "16KB", "4", "5"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if pickupFrom(out) == "" || !strings.Contains(errOut, "can't read the size") {
		t.Errorf("generate should ask again for a bad size and show a pickup code:\n%s\n%s", out, errOut)
	}
	if !strings.Contains(out, "alex: 16.0 KB of 16.0 KB left") || !strings.Contains(out, "sam: 64.0 KB") {
		t.Errorf("status should show both contacts:\n%s", out)
	}
	if _, err := os.Stat("alex.oxv"); err != nil {
		t.Errorf("alex.oxv wasn't made: %v", err)
	}
}

func TestMenuGenerateIntoFolder(t *testing.T) {
	t.Chdir(setUpPair(t))
	if err := os.Mkdir("usb", 0o700); err != nil {
		t.Fatal(err)
	}
	// A folder, such as Alex's USB stick, is typed where Alex's vault goes:
	// the vault is saved inside it, with the suggested file name.
	_, errOut, code := runScript(t, newScript("1", jamiePW, "3", "alex", "", "usb", "16KB", "5"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if info, err := vault.Inspect(filepath.Join("usb", "alex.oxv")); err != nil || !info.Pickup {
		t.Errorf("alex.oxv should be inside the folder, locked with a pickup code: %+v, %v", info, err)
	}
	if _, err := os.Stat("usb.oxv"); err == nil {
		t.Error("the folder's name was used as a file name next to it")
	}
}

func TestMenuGenerateFails(t *testing.T) {
	t.Chdir(t.TempDir())
	saved := systemRandom
	systemRandom = stuck{}
	defer func() { systemRandom = saved }()
	// Generate a new pair (1) as in TestMenuNewUser, with randomness that has
	// broken down. Both new vaults are removed again, and the menu lists the
	// vaults in the folder again: there are none, so quit (q).
	_, errOut, code := runScript(t, newScript("1", "jamie", "sam", "", "", "64KB", jamiePW, jamiePW, "q"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "failed a health test") || !strings.Contains(errOut, "sam.oxv and jamie.oxv, which openxor had just created, were removed again.") {
		t.Errorf("the menu should say the pads couldn't be made, and that both vaults were removed:\n%s", errOut)
	}
	if found, _ := filepath.Glob("*.oxv"); len(found) != 0 {
		t.Errorf("vault files were left behind: %v", found)
	}
}

func TestMenuEndOfInput(t *testing.T) {
	t.Chdir(setUpPair(t))
	// The input ends (Ctrl-D) at the menu: openxor closes the vault and stops.
	_, errOut, code := runScript(t, newScript("1", jamiePW))
	if code != 0 || !strings.Contains(errOut, "Closed jamie.oxv") {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
}

func TestMenuNeedsTerminal(t *testing.T) {
	_, errOut, code := run(t, "1\n")
	if code != 2 || !strings.Contains(errOut, "Usage") {
		t.Fatalf("openxor with no arguments and no terminal should print usage and exit 2: code %d\n%s", code, errOut)
	}
}

func TestHints(t *testing.T) {
	dir, pickup := newPair(t)
	sam := filepath.Join(dir, "sam.oxv")
	jamie := filepath.Join(dir, "jamie.oxv")
	pw := filepath.Join(dir, "jamie.pw")

	// A wrong pickup code, and something that isn't one at all.
	wrong := writeFile(t, dir, "wrong", "tango vortex lilac pebble 17\n")
	if _, errOut, code := run(t, "", "open", "--vault", sam, "--password-file", wrong, "--arrived", "post"); code != 1 || !strings.Contains(errOut, "pickup code doesn't open sam.oxv") || !strings.Contains(errOut, "four words and a number") {
		t.Errorf("wrong pickup code: code %d\n%s", code, errOut)
	}
	notCode := writeFile(t, dir, "notcode", "hunter2\n")
	if _, errOut, code := run(t, "", "open", "--vault", sam, "--password-file", notCode, "--arrived", "post"); code != 1 || !strings.Contains(errOut, "doesn't look like a pickup code") || strings.Contains(errOut, "hunter2") {
		t.Errorf("not a pickup code: code %d\n%s", code, errOut)
	}
	if !opens(sam, pickup) {
		t.Fatal("a wrong pickup code changed the vault")
	}
	// The example in the explanation must itself look like a pickup code.
	_, errOut, _ := run(t, "", "open", "--vault", sam, "--password-file", wrong, "--arrived", "post")
	_, example, _ := strings.Cut(errOut, `such as "`)
	if example, _, _ = strings.Cut(example, `"`); !looksLikePickupCode(example) {
		t.Errorf("the example pickup code %q isn't four words and a number", example)
	}
	// Using a vault still locked with its pickup code warns its maker not to open it.
	if _, errOut, code := run(t, "hello", "send", "--vault", sam, "--to", "jamie"); code != 1 || !strings.Contains(errOut, "If you made it for a contact, don't open it") {
		t.Errorf("vault still locked with its pickup code: code %d\n%s", code, errOut)
	}

	// A missing vault, a folder, a wrong password, and a contact that already exists.
	if _, errOut, code := run(t, "", "status", "--vault", filepath.Join(dir, "nobody.oxv"), "--password-file", pw); code != 1 || !strings.Contains(errOut, "there's no file at") {
		t.Errorf("missing vault: code %d\n%s", code, errOut)
	}
	if _, errOut, code := run(t, "", "status", "--vault", dir, "--password-file", pw); code != 1 || !strings.Contains(errOut, "is a folder, not a vault") || strings.Contains(errOut, "wiped") {
		t.Errorf("a folder: code %d\n%s", code, errOut)
	}
	badPW := writeFile(t, dir, "bad.pw", "not the password\n")
	if _, errOut, code := run(t, "", "status", "--vault", jamie, "--password-file", badPW); code != 1 || !strings.Contains(errOut, "Caps Lock") {
		t.Errorf("wrong password: code %d\n%s", code, errOut)
	}
	again := filepath.Join(dir, "sam2.oxv")
	if _, errOut, code := run(t, "", "generate", "--vault", jamie, "--name", "jamie", "--contact", "sam", "--contact-vault", again, "--size", "4KB", "--password-file", pw); code != 1 || !strings.Contains(errOut, `such as "sam-2"`) {
		t.Errorf("duplicate contact: code %d\n%s", code, errOut)
	}
	if _, err := os.Stat(again); err == nil {
		t.Error("a vault file was left behind for a duplicate contact")
	}

	// Running out of pad suggests making new pads.
	alex := filepath.Join(dir, "alex.oxv")
	if _, errOut, code := run(t, "", "generate", "--vault", jamie, "--name", "jamie", "--contact", "alex", "--contact-vault", alex, "--size", "4KB", "--password-file", pw); code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	big := writeFile(t, dir, "big.bin", strings.Repeat("x", 5000))
	if _, errOut, code := run(t, "", "send", "--vault", jamie, "--to", "alex", "--file", big, "--out", filepath.Join(dir, "big.oxr"), "--password-file", pw); code != 1 || !strings.Contains(errOut, "isn't enough pad left") || !strings.Contains(errOut, `"alex-2"`) {
		t.Errorf("pad full: code %d\n%s", code, errOut)
	}
}

func TestSavedMessageNamesDontClash(t *testing.T) {
	dir := setUpPair(t)
	t.Chdir(dir)
	pw := filepath.Join(dir, "jamie.pw")
	if _, errOut, code := run(t, "", "generate", "--vault", "jamie.oxv", "--name", "jamie", "--contact", "alex", "--contact-vault", "alex.oxv", "--size", "16KB", "--password-file", pw); code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	// The first message to each contact starts at the same place in its pad,
	// so the second file saved gets a number added instead of failing.
	doc := writeFile(t, dir, "note.txt", "hello")
	for _, to := range []string{"sam", "alex"} {
		if _, errOut, code := run(t, "", "send", "--vault", "jamie.oxv", "--to", to, "--file", doc, "--password-file", pw); code != 0 {
			t.Fatalf("send to %s: code %d\n%s", to, code, errOut)
		}
	}
	if _, err := os.Stat("msg-000000000000-2.oxr"); err != nil {
		t.Errorf("the second message wasn't saved under a new name: %v", err)
	}
	if err := os.Mkdir("got", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := run(t, "", "receive", "--vault", "sam.oxv", "--in", "msg-000000000000.oxr", "--out-dir", "got", "--password-file", filepath.Join(dir, "sam.pw")); code != 0 {
		t.Errorf("Sam can't read the first message: %s", errOut)
	}
}

func TestCleanPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home folder")
	}
	cases := []struct{ in, want string }{
		{`  "my vault.oxv" `, "my vault.oxv"},
		{`'my vault.oxv'`, "my vault.oxv"},
		{"~/v.oxv", filepath.Join(home, "v.oxv")},
		{"plain.oxv", "plain.oxv"},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, struct{ in, want string }{`my\ vault\ \(2\).oxv`, "my vault (2).oxv"})
	}
	for _, c := range cases {
		if got := cleanPath(c.in); got != c.want {
			t.Errorf("cleanPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{"Sam": "sam.oxv", "a/b": "a-b.oxv", "Jo Smith": "jo smith.oxv"} {
		if got := fileName(in); got != want {
			t.Errorf("fileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLooksLikePickupCode(t *testing.T) {
	for code, want := range map[string]bool{"maple orbit river stone 42": true, "maple orbit river 42": false, "a b c d 9": false, "a b c d e": false} {
		if got := looksLikePickupCode(code); got != want {
			t.Errorf("looksLikePickupCode(%q) = %v", code, got)
		}
	}
}

// TestMenuNoHardware generates a pair of vaults from the menu on a computer
// without hardware randomness: openxor asks before using the standard
// randomness alone, and labels the pads if it does.
func TestMenuNoHardware(t *testing.T) {
	t.Chdir(t.TempDir())
	useHardware(t, noHardware)
	// Generate (1), names, the suggested files, then go back (2) when told
	// there's no hardware randomness, and quit (q).
	_, errOut, code := runScript(t, newScript("1", "jamie", "sam", "", "", "2", "q"))
	if code != 0 || !strings.Contains(errOut, "found no hardware randomness here") {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if found, _ := vaultsHere(); len(found) != 0 {
		t.Fatalf("going back made vaults: %v", found)
	}
	// Again, making them anyway (1): a small pad, a password twice, then
	// status (4) and quit (5).
	out, errOut, code := runScript(t, newScript("1", "jamie", "sam", "", "", "1", "64KB", jamiePW, jamiePW, "4", "5"))
	if code != 0 || pickupFrom(out) == "" {
		t.Fatalf("menu: code %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "sam: 64.0 KB of 64.0 KB left for sending  [standard randomness: not P = NP-proof]") {
		t.Errorf("status should label the pads:\n%s", out)
	}
}

// TestMenuSuggestsSize checks that the menu suggests a pad size that takes
// about 10 minutes at the speed measured, and makes it when Enter is pressed.
func TestMenuSuggestsSize(t *testing.T) {
	t.Chdir(t.TempDir())
	out, errOut, code := runScript(t, newScript("1", "jamie", "sam", "", "", "", jamiePW, jamiePW, "4", "5"))
	if code != 0 {
		t.Fatalf("menu: code %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "Pad size [112KB]:") || !strings.Contains(flat(errOut), "112.0 KB takes about 10 minutes to make here, and covers about 800 short messages each way") {
		t.Errorf("the menu should suggest 112KB:\n%s", errOut)
	}
	if !strings.Contains(out, "sam: 112.0 KB of 112.0 KB left for sending\n") {
		t.Errorf("status should show the suggested size, with no warning:\n%s", out)
	}
}
