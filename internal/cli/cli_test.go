// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"openxor.com/internal/hwrand"
	"openxor.com/message"
	"openxor.com/vault"
)

// realHardware finds this computer's real hardware randomness, and
// realMixSpeed measures it, for the tests that use them; the others use
// testHardware, which is faster, and claim testSpeed.
var realHardware, realMixSpeed = findHardware, mixSpeed

// testSpeed is the speed tests claim the hardware mixes at, in bytes per
// second, so that without --size openxor generate makes small pads: 112 KB
// each way.
const testSpeed = 400

// testHardware stands in for this computer's hardware randomness in tests:
// random bytes from the operating system, credited with 4 bits per byte. A
// USB generator at device is real.
func testHardware(device string) []*hwrand.Source {
	s := hwrand.FromReader("test noise", "random bytes standing in for hardware", rand.Reader, 4)
	found := []*hwrand.Source{s}
	if device != "" {
		found = append(found, hwrand.Device(device))
	}
	for _, s := range found {
		s.Check()
	}
	return found
}

// useHardware makes the test use find instead of testHardware.
func useHardware(t *testing.T, find func(string) []*hwrand.Source) {
	t.Helper()
	findHardware = find
	t.Cleanup(func() { findHardware = testHardware })
}

// noHardware finds only a source that fails its check, as on a computer
// without hardware randomness.
func noHardware(string) []*hwrand.Source {
	s := hwrand.FromReader("broken noise", "a source stuck on one value", bytes.NewReader(make([]byte, 1<<20)), 4)
	s.Check()
	return []*hwrand.Source{s}
}

// goesStuck gives n random bytes, then only zeros.
type goesStuck struct{ n int }

func (g *goesStuck) Read(p []byte) (int, error) {
	k := min(len(p), max(g.n, 0))
	rand.Read(p[:k])
	clear(p[k:])
	g.n -= k
	return len(p), nil
}

func TestMain(m *testing.M) {
	fast := vault.Settings{MemoryKiB: 64, Passes: 1, Lanes: 1}
	testSettings = &fast
	findHardware = testHardware
	mixSpeed = func([]*hwrand.Source) float64 { return testSpeed }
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
	for _, want := range []string{"✓ test noise", "Making 64.0 KB of pad in each direction takes about 5 minutes here",
		"✓ Made 128.0 KB of pad", "Randomness: test noise, mixed with this computer's standard generator"} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("generate should say %q:\n%s", want, errOut)
		}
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
	if code != 0 || !strings.Contains(out, "sam") || strings.Contains(out, "standard randomness") {
		t.Fatalf("status should show sam, with no warning for pads made with hardware randomness:\n%s", out)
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
	// The menu says so, then lists the vaults again: quit (q).
	if _, errOut, code := runScript(t, newScript("1", "q")); code != 0 || !strings.Contains(errOut, says) || strings.Contains(errOut, "Unlocked") {
		t.Errorf("menu: code %d\n%s", code, errOut)
	}

	// Once the other one closes it, it opens again.
	v.Close()
	if out, errOut, code := run(t, "", "status", "--vault", "jamie.oxv", "--password-file", "jamie.pw"); code != 0 || !strings.Contains(out, "sam") {
		t.Errorf("status after the other one closed: code %d\n%s", code, errOut)
	}
}

func generateArgs(dir, contact string) []string {
	return []string{"generate", "--vault", filepath.Join(dir, "jamie.oxv"), "--name", "jamie", "--contact", contact,
		"--contact-vault", filepath.Join(dir, contact+".oxv"), "--password-file", filepath.Join(dir, "jamie.pw")}
}

// TestGenerateNeedsHardware checks that openxor generate makes nothing
// without hardware randomness, unless --standard-randomness is given, and
// that pads made that way are labelled (white paper section 5).
func TestGenerateNeedsHardware(t *testing.T) {
	useHardware(t, noHardware)
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	args := append(generateArgs(dir, "sam"), "--size", "64KB")
	_, errOut, code := run(t, "", args...)
	if code != 1 || !strings.Contains(errOut, "✗ broken noise") || !strings.Contains(errOut, "found no hardware randomness") ||
		!strings.Contains(errOut, "--standard-randomness") || !strings.Contains(errOut, "--rng") {
		t.Fatalf("generate without hardware randomness: code %d, want 1 and an explanation\n%s", code, errOut)
	}
	for _, name := range []string{"jamie.oxv", "sam.oxv"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was made although generate refused: %v", name, err)
		}
	}
	out, errOut, code := run(t, "", append(args, "--standard-randomness")...)
	if code != 0 || len(strings.Fields(out)) != 5 || !strings.Contains(errOut, "standard generator only") {
		t.Fatalf("generate --standard-randomness: code %d\n%s%s", code, out, errOut)
	}
	out, _, _ = run(t, "", "status", "--vault", filepath.Join(dir, "jamie.oxv"), "--password-file", pw)
	if !strings.Contains(out, "sam: 64.0 KB of 64.0 KB left for sending  [standard randomness: not P = NP-proof]") {
		t.Fatalf("pads made from standard randomness should be labelled:\n%s", out)
	}
}

// TestGenerateStopsWhenHardwareFails checks that when hardware randomness
// fails a health test halfway through, openxor generate stops, removes the
// contact's half-made vault, leaves the user's vault exactly as it was, and
// says so.
func TestGenerateStopsWhenHardwareFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	if _, errOut, code := run(t, "", append(generateArgs(dir, "sam"), "--size", "16KB")...); code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	jamie := filepath.Join(dir, "jamie.oxv")
	before, err := os.ReadFile(jamie)
	if err != nil {
		t.Fatal(err)
	}

	useHardware(t, func(string) []*hwrand.Source {
		s := hwrand.FromReader("flaky noise", "a source that gets stuck", &goesStuck{n: 200 << 10}, 4)
		s.Check()
		return []*hwrand.Source{s}
	})
	out, errOut, code := run(t, "", append(generateArgs(dir, "alex"), "--size", "64KB")...)
	if code != 1 || out != "" {
		t.Fatalf("generate with failing hardware: code %d, want 1 and no pickup code\n%s%s", code, out, errOut)
	}
	for _, want := range []string{"stopped: the randomness failed a health test", "flaky noise failed a health test: the byte 0x00 came",
		filepath.Join(dir, "alex.oxv") + ", which openxor had just created, was removed again.", "Your vault " + jamie + " is as it was.",
		"Try again. If it happens again, run openxor selftest"} {
		if !strings.Contains(flat(errOut), want) {
			t.Errorf("generate should say %q:\n%s", want, errOut)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "alex.oxv")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the contact's half-made vault was left behind: %v", err)
	}
	if after, err := os.ReadFile(jamie); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the user's vault changed (%d bytes before, %d after): %v", len(before), len(after), err)
	}
}

// TestGenerateDefaultSize checks the size chosen without --size: about 10
// minutes' worth at the speed measured, here testSpeed.
func TestGenerateDefaultSize(t *testing.T) {
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	_, errOut, code := run(t, "", generateArgs(dir, "sam")...)
	if code != 0 {
		t.Fatalf("generate: %s", errOut)
	}
	if want := "No --size given, so each pad will be 112.0 KB: enough for about 800 short messages each way, of up to 100 characters each. Making both pads takes about 10 minutes here."; !strings.Contains(flat(errOut), want) {
		t.Errorf("generate should say %q:\n%s", want, errOut)
	}
	if out, _, _ := run(t, "", "status", "--vault", filepath.Join(dir, "jamie.oxv"), "--password-file", pw); !strings.Contains(out, "sam: 112.0 KB of 112.0 KB left") {
		t.Errorf("status:\n%s", out)
	}
}

// TestGenerateWithDevice uses a fake USB generator, a file of random bytes,
// with --rng. openxor itself refuses an ordinary file.
func TestGenerateWithDevice(t *testing.T) {
	hwrand.AllowFiles = true
	t.Cleanup(func() { hwrand.AllowFiles = false })
	dir := t.TempDir()
	writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	noise := make([]byte, 2<<20)
	rand.Read(noise)
	device := filepath.Join(dir, "rng")
	if err := os.WriteFile(device, noise, 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := run(t, "", append(generateArgs(dir, "sam"), "--size", "64KB", "--rng", device)...)
	if code != 0 || len(strings.Fields(out)) != 5 {
		t.Fatalf("generate --rng: code %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "✓ the USB generator at") || !strings.Contains(flat(errOut), "Randomness: test noise and the USB generator at") {
		t.Errorf("generate should say it used the USB generator:\n%s", errOut)
	}

	// A device that doesn't work stops openxor before it makes anything.
	missing := filepath.Join(dir, "no-such-device")
	_, errOut, code = run(t, "", append(generateArgs(dir, "alex"), "--size", "64KB", "--rng", missing)...)
	if code != 1 || !strings.Contains(flat(errOut), "can't be used, so openxor stopped before making anything") ||
		!strings.Contains(flat(errOut), "because there's nothing at that path") {
		t.Fatalf("generate with a missing --rng device: code %d\n%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "alex.oxv")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a vault was made although the device failed: %v", err)
	}

	// So does an ordinary file, whose bytes would be the same for every pair
	// of pads made from it.
	hwrand.AllowFiles = false
	_, errOut, code = run(t, "", append(generateArgs(dir, "alex"), "--size", "64KB", "--rng", device)...)
	if code != 1 || !strings.Contains(flat(errOut), "because it's an ordinary file, not a generator") {
		t.Fatalf("generate with an ordinary file as the --rng device: code %d\n%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "alex.oxv")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a vault was made from an ordinary file: %v", err)
	}
}

// TestRealHardware runs selftest, generate and scramble with this computer's
// real hardware randomness, so the test log shows what each machine has and
// how long scrambling takes.
func TestRealHardware(t *testing.T) {
	useHardware(t, realHardware)
	mixSpeed = realMixSpeed
	t.Cleanup(func() { mixSpeed = func([]*hwrand.Source) float64 { return testSpeed } })
	out, errOut, code := run(t, "", "selftest")
	t.Logf("openxor selftest: exit code %d\n%s%s", code, out, errOut)
	if !strings.Contains(out, "✓ Hardware randomness:") || !strings.Contains(flat(out), "timing jitter, tiny, unpredictable differences") {
		t.Fatalf("selftest should find timing jitter here")
	}
	dir := t.TempDir()
	pw := writeFile(t, dir, "jamie.pw", "jamie's long password\n")
	out, errOut, code = run(t, "", append(generateArgs(dir, "sam"), "--size", "16KB")...)
	t.Logf("openxor generate --size 16KB: exit code %d\n%s", code, errOut)
	if code != 0 || len(strings.Fields(out)) != 5 {
		t.Fatalf("generate: code %d", code)
	}
	if out, _, _ := run(t, "", "status", "--vault", filepath.Join(dir, "jamie.oxv"), "--password-file", pw); !strings.Contains(out, "sam: 16.0 KB") || strings.Contains(out, "standard randomness") {
		t.Errorf("pads made with hardware randomness should have no warning:\n%s", out)
	}

	// A typed secret should take no longer than the start-up check.
	for _, kn := range [][2]string{{"2", "2"}, {"5", "3"}} {
		start := time.Now()
		folder := makeFolder(t, filepath.Join(dir, "typed-"+kn[1]+"-of-"+kn[0]))
		_, errOut, code := runScript(t, newScript("Hasta la vista, baby", "Hasta la vista, baby"),
			"scramble", "--shards", kn[0], "--required", kn[1], "--out", folder)
		t.Logf("openxor scramble, a typed secret, %s of %s: exit code %d after %s\n%s", kn[1], kn[0], code, took(time.Since(start)), errOut)
		if code != 0 || !strings.Contains(flat(errOut), "so these shards are P = NP-proof.") {
			t.Fatalf("scramble a typed secret: code %d", code)
		}
	}
	file := writeFile(t, dir, "test.bin", randomText(t, 128<<10))
	start := time.Now()
	_, errOut, code = run(t, "", "scramble", file, "--out", makeFolder(t, filepath.Join(dir, "file")))
	t.Logf("openxor scramble, a 128 KB file, 2 of 2: exit code %d after %s\n%s", code, took(time.Since(start)), errOut)
	if code != 0 || !strings.Contains(flat(errOut), "so these shards are P = NP-proof.") {
		t.Fatalf("scramble a file: code %d", code)
	}
}

// TestExplainPermission checks what openxor says when the system won't let it
// open a USB generator, which has a different usual cause on each system.
func TestExplainPermission(t *testing.T) {
	got := explainSource(&os.PathError{Op: "open", Path: "the generator", Err: os.ErrPermission})
	want := map[string]string{"windows": "another program", "linux": "dialout group"}[runtime.GOOS]
	if want == "" {
		want = "this account isn't allowed to read it"
	}
	if !strings.Contains(got, want) {
		t.Errorf("on %s, a refused device should be explained with %q, not:\n%s", runtime.GOOS, want, got)
	}
}

func TestSizeWords(t *testing.T) {
	for n, want := range map[uint64]string{7: "7", 99: "99", 796: "800", 7281: "7,300", 268435: "270,000", 1234567: "1,200,000"} {
		if got := approx(n); got != want {
			t.Errorf("approx(%d) = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[uint64]string{1 << 30: "1GB", 37 << 20: "37MB", 112 << 10: "112KB", 4097: "4097"} {
		if got := sizeText(n); got != want {
			t.Errorf("sizeText(%d) = %q, want %q", n, got, want)
		}
		if n%16 == 0 {
			if back, err := parseSize(want); err != nil || back != n {
				t.Errorf("parseSize(%q) = %d, %v", want, back, err)
			}
		}
	}
	for speed, want := range map[float64]uint64{1e12: 1 << 30, 100 << 10: 29 << 20, 400: 112 << 10, 10: 64 << 10} {
		if got := defaultSize(speed); got != want {
			t.Errorf("defaultSize(%v) = %d, want %d", speed, got, want)
		}
	}
	if shortMessage() != 144 {
		t.Errorf("a 100-character message uses %d bytes of pad, want 144", shortMessage())
	}
}
