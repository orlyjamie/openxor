// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
