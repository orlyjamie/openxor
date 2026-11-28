// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openxor.com/message"
	"openxor.com/vault"
)

func TestMain(m *testing.M) {
	fast := vault.Settings{MemoryKiB: 64, Passes: 1, Lanes: 1}
	testSettings = &fast
	os.Exit(m.Run())
}

func run(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pwJamie := writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	pwSam := writeFile(t, dir, "sam.pw", "sam's own password\n")
	jamie := filepath.Join(dir, "jamie.oxv")
	sam := filepath.Join(dir, "sam.oxv")

	// Jamie generates a pair of vaults.
	out, errOut, code := run(t, "", "generate", "--vault", jamie, "--name", "jamie", "--contact", "sam",
		"--contact-vault", sam, "--size", "64KB", "--password-file", pwJamie)
	if code != 0 {
		t.Fatalf("%s: %s", "generate", errOut)
	}
	pickup := strings.TrimSpace(out)
	if len(strings.Fields(pickup)) != 5 {
		t.Fatalf("expected a pickup code on stdout, got %q", out)
	}
	if !strings.Contains(errOut, "never in the same parcel or message") {
		t.Fatalf("%s should explain how to hand over the vault:\n%s", "generate", errOut)
	}
	codeFile := writeFile(t, dir, "pickup", "  "+strings.ToUpper(pickup)+"\n")

	// Sam's vault can't be used until Sam opens it with the pickup code.
	if _, errOut, code := run(t, "hello", "send", "--vault", sam, "--to", "jamie", "--password-file", codeFile); code != 1 || !strings.Contains(errOut, "pickup code") {
		t.Fatalf("send from an unopened vault: code %d, %s", code, errOut)
	}
	out, errOut, code = run(t, "", "open", "--vault", sam, "--password-file", codeFile, "--new-password-file", pwSam, "--arrived", "internet")
	if code != 0 {
		t.Fatalf("open: %s", errOut)
	}
	if !strings.Contains(out, "jamie") || !strings.Contains(out, "travelled over the internet") {
		t.Fatalf("open should show the contact and the internet label:\n%s", out)
	}
	if _, _, code := run(t, "", "status", "--vault", sam, "--password-file", codeFile); code != 1 {
		t.Fatal("the pickup code still opens the vault after first use")
	}

	// Sending to someone who isn't a contact fails before anything is used.
	if _, errOut, code := run(t, "hi\n", "send", "--vault", jamie, "--to", "alex", "--password-file", pwJamie); code != 1 || !strings.Contains(errOut, `no contact called "alex"`) {
		t.Fatalf("send to an unknown contact: code %d, %s", code, errOut)
	}

	// Jamie sends a line; Sam reads it once.
	line, errOut, code := run(t, "Hasta la vista, baby\n", "send", "--vault", jamie, "--to", "sam", "--password-file", pwJamie)
	if code != 0 || !strings.HasPrefix(line, "oxr:") {
		t.Fatalf("send: code %d, %q, %s", code, line, errOut)
	}
	got, errOut, code := run(t, line, "receive", "--vault", sam, "--password-file", pwSam)
	if code != 0 || strings.TrimSpace(got) != "Hasta la vista, baby" || !strings.Contains(errOut, "From jamie") {
		t.Fatalf("receive: code %d, %q, %s", code, got, errOut)
	}
	if _, errOut, code := run(t, line, "receive", "--vault", sam, "--password-file", pwSam); code != 1 || !strings.Contains(errOut, "already been read") {
		t.Fatalf("second receive: code %d, %s", code, errOut)
	}

	// Sam replies as a block.
	block, _, code := run(t, "I'll be back\n", "send", "--vault", sam, "--to", "jamie", "--block", "--password-file", pwSam)
	if code != 0 || !strings.Contains(block, "BEGIN OPENXOR MESSAGE") {
		t.Fatalf("send --block: %q", block)
	}
	if got, errOut, code := run(t, block, "receive", "--vault", jamie, "--password-file", pwJamie); code != 0 || strings.TrimSpace(got) != "I'll be back" {
		t.Fatalf("receive block: code %d, %q, %s", code, got, errOut)
	}

	// Jamie sends a file; Sam saves it.
	report := writeFile(t, dir, "report.pdf", "pretend this is a PDF\x00\x01\x02")
	msgPath := filepath.Join(dir, "msg.oxr")
	if _, errOut, code := run(t, "", "send", "--vault", jamie, "--to", "sam", "--file", report, "--out", msgPath, "--password-file", pwJamie); code != 0 {
		t.Fatalf("send --file: %s", errOut)
	}
	inbox := filepath.Join(dir, "inbox")
	if err := os.Mkdir(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := run(t, "", "receive", "--vault", sam, "--in", msgPath, "--out-dir", inbox, "--password-file", pwSam); code != 0 {
		t.Fatalf("receive --in: %s", errOut)
	}
	if b, err := os.ReadFile(filepath.Join(inbox, "report.pdf")); err != nil || string(b) != "pretend this is a PDF\x00\x01\x02" {
		t.Fatalf("received file: %q, %v", b, err)
	}

	// Status, then forget.
	out, _, code = run(t, "", "status", "--vault", jamie, "--password-file", pwJamie)
	if code != 0 || !strings.Contains(out, "sam") || !strings.Contains(out, "standard randomness") {
		t.Fatalf("status:\n%s", out)
	}
	if _, errOut, code := run(t, "", "forget", "--vault", jamie, "--yes", "--password-file", pwJamie, "sam"); code != 0 {
		t.Fatalf("forget: %s", errOut)
	}
	if out, _, _ := run(t, "", "status", "--vault", jamie, "--password-file", pwJamie); !strings.Contains(out, "no contacts yet") {
		t.Fatalf("status after forget:\n%s", out)
	}
}

func TestMistakes(t *testing.T) {
	dir := t.TempDir()
	pw := writeFile(t, dir, "pw", "a long enough password\n")
	vaultPath := filepath.Join(dir, "v.oxv")
	cases := []struct {
		name  string
		stdin string
		args  []string
		code  int
		says  string
	}{
		{"no command", "", nil, 2, "Usage"},
		{"unknown command", "", []string{"encrypt"}, 2, "unknown command"},
		{"missing flag", "", []string{"status"}, 2, "--vault"},
		{"no vault file", "", []string{"status", "--vault", vaultPath, "--password-file", pw}, 1, ""},
		{"bad size", "", []string{"generate", "--vault", vaultPath, "--name", "a", "--contact", "b", "--contact-vault", filepath.Join(dir, "b.oxv"), "--size", "lots"}, 2, "size"},
		{"not a message", "hello", []string{"receive", "--vault", vaultPath, "--password-file", pw}, 1, "isn't an openxor message"},
		{"short password", "", []string{"generate", "--vault", vaultPath, "--name", "a", "--contact", "b", "--contact-vault", filepath.Join(dir, "c.oxv"), "--password-file", writeFile(t, dir, "short", "abc\n")}, 1, "at least 8"},
	}
	for _, c := range cases {
		_, errOut, code := run(t, c.stdin, c.args...)
		if code != c.code || !strings.Contains(errOut, c.says) {
			t.Errorf("%s: code %d, want %d; stderr %q should contain %q", c.name, code, c.code, errOut, c.says)
		}
	}
	if out, _, code := run(t, "", "version"); code != 0 || !strings.HasPrefix(out, "openxor ") {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestNoPasswordWithoutTerminal(t *testing.T) {
	dir := t.TempDir()
	pw := writeFile(t, dir, "pw", "a long enough password\n")
	path := filepath.Join(dir, "v.oxv")
	if _, errOut, code := run(t, "", "generate", "--vault", path, "--name", "a", "--contact", "b", "--contact-vault", filepath.Join(dir, "b.oxv"), "--size", "4KB", "--password-file", pw); code != 0 {
		t.Fatal(errOut)
	}
	_, errOut, code := run(t, "", "status", "--vault", path)
	if code != 2 || !strings.Contains(errOut, "--password-file") {
		t.Fatalf("status with no terminal and no password file: code %d, %s", code, errOut)
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]uint64{"40MB": 40 << 20, "1GB": 1 << 30, "1gib": 1 << 30, "65536": 65536, "4KB": 4096, " 8k ": 8192}
	for in, want := range good {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "lots", "1KB", "2TB", "-5MB"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) should fail", in)
		}
	}
}

// A generate that fails removes every vault file it created, and says exactly
// what was and wasn't changed.
func TestGenerateFailsCleanly(t *testing.T) {
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", jamiePW+"\n")
	jamie, sam, alex := filepath.Join(dir, "jamie.oxv"), filepath.Join(dir, "sam.oxv"), filepath.Join(dir, "alex.oxv")
	generate := func(contact, contactVault string) (string, int) {
		t.Helper()
		_, errOut, code := run(t, "", "generate", "--vault", jamie, "--name", "jamie", "--contact", contact,
			"--contact-vault", contactVault, "--size", "64KB", "--password-file", pw)
		return errOut, code
	}
	gone := func(path string) bool {
		_, err := os.Stat(path)
		return errors.Is(err, os.ErrNotExist)
	}

	// The contact's vault can't be created, in a folder that isn't there, so
	// Jamie's vault, which this run created, is removed again.
	errOut, code := generate("sam", filepath.Join(dir, "missing", "sam.oxv"))
	if code != 1 || !gone(jamie) || !strings.Contains(errOut, "couldn't be created") || !strings.Contains(errOut, jamie+", which openxor had just created, was removed again.") {
		t.Errorf("contact's vault can't be created: code %d, jamie.oxv gone: %v\n%s", code, gone(jamie), errOut)
	}

	// With Jamie's vault there before, a failure leaves it as it was, down to
	// its size on the drive.
	if errOut, code := generate("sam", sam); code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	before, err := os.Stat(jamie)
	if err != nil {
		t.Fatal(err)
	}
	saved := systemRandom
	systemRandom = stuck{}
	errOut, code = generate("alex", alex)
	systemRandom = saved
	after, err := os.Stat(jamie)
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 || !gone(alex) || after.Size() != before.Size() {
		t.Errorf("broken randomness: code %d, alex.oxv gone: %v, jamie.oxv %d bytes, was %d\n%s", code, gone(alex), after.Size(), before.Size(), errOut)
	}
	for _, want := range []string{"failed a health test", alex + ", which openxor had just created, was removed again.", "Your vault " + jamie + " is as it was."} {
		if !strings.Contains(errOut, want) {
			t.Errorf("broken randomness: the error should say %q:\n%s", want, errOut)
		}
	}

	// A contact's vault that's already there: nothing is created or changed.
	errOut, code = generate("alex", sam)
	if code != 1 || !strings.Contains(errOut, "already exists, and openxor won't overwrite it") || !strings.Contains(errOut, "Your vault "+jamie+" is as it was.") || strings.Contains(errOut, "removed") {
		t.Errorf("contact's vault already there: code %d\n%s", code, errOut)
	}
	if info, err := vault.Inspect(sam); err != nil || !info.Pickup {
		t.Errorf("sam.oxv was changed: %+v, %v", info, err)
	}
	if out, _, _ := run(t, "", "status", "--vault", jamie, "--password-file", pw); !strings.Contains(out, "sam: 64.0 KB") || strings.Contains(out, "alex") {
		t.Errorf("Jamie's contacts after the failures:\n%s", out)
	}
}

// send --out refuses a file that's already there, or can't be made, before
// any pad is used.
func TestSendOutRefused(t *testing.T) {
	dir := setUpPair(t)
	jamie, pw := filepath.Join(dir, "jamie.oxv"), filepath.Join(dir, "jamie.pw")
	taken := writeFile(t, dir, "taken.oxr", "keep me")
	for _, out := range []string{taken, filepath.Join(dir, "no such folder", "msg.oxr")} {
		_, errOut, code := run(t, "Hasta la vista, baby\n", "send", "--vault", jamie, "--to", "sam", "--out", out, "--password-file", pw)
		if code != 1 || !strings.Contains(errOut, "no pad was used") {
			t.Errorf("--out %s: code %d\n%s", out, code, errOut)
		}
	}
	if b, err := os.ReadFile(taken); err != nil || string(b) != "keep me" {
		t.Errorf("the file already there was changed: %q, %v", b, err)
	}

	// A file that appears after the first check is refused too, still
	// before any pad is used.
	v, err := vault.Open(jamie, []byte(jamiePW))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	p := message.Plain{Kind: message.KindText, Content: []byte("Hasta la vista, baby")}
	if err := sendPlain(v, "sam", p, delivery{out: taken}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "no pad was used") {
		t.Errorf("sendPlain to a file that's already there: %v", err)
	}
	if c := v.Contacts(); len(c) != 1 || c[0].SendLeft != c[0].SendSize {
		t.Errorf("pad was used: %+v", c)
	}
}

// A vault that another openxor has open is refused with a plain message,
// before any password is asked for.
func TestVaultOpenElsewhere(t *testing.T) {
	t.Chdir(setUpPair(t))
	v, err := vault.Open("jamie.oxv", []byte(jamiePW))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	const says = "jamie.oxv is open in another openxor window. Close that one first"

	// There is no terminal and no password file here, so this would fail
	// differently if it asked for the password.
	if _, errOut, code := run(t, "", "status", "--vault", "jamie.oxv"); code != 1 || !strings.Contains(errOut, says) {
		t.Errorf("status: code %d\n%s", code, errOut)
	}
	if _, errOut, code := run(t, "", "generate", "--vault", "jamie.oxv", "--name", "jamie", "--contact", "alex",
		"--contact-vault", "alex.oxv", "--size", "16KB", "--password-file", "jamie.pw"); code != 1 || !strings.Contains(errOut, says) {
		t.Errorf("generate: code %d\n%s", code, errOut)
	}
	if _, err := os.Stat("alex.oxv"); err == nil {
		t.Error("generate made a contact's vault although the user's vault was open elsewhere")
	}
	// The menu says so, then lists the vaults again: quit (5).
	if _, errOut, code := runScript(t, newScript("1", "5")); code != 0 || !strings.Contains(errOut, says) || strings.Contains(errOut, "Unlocked") {
		t.Errorf("menu: code %d\n%s", code, errOut)
	}

	// Once the other one closes it, it opens again.
	v.Close()
	if out, errOut, code := run(t, "", "status", "--vault", "jamie.oxv", "--password-file", "jamie.pw"); code != 0 || !strings.Contains(out, "sam") {
		t.Errorf("status after the other one closed: code %d\n%s", code, errOut)
	}
}
