// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRealTerminalScramble(t *testing.T) {
	dir := t.TempDir()
	typist, pts := openPTY(t)
	// The secret is typed twice at a real terminal, without being shown.
	typeIn(t, typist, "correct horse battery staple\ncorrect horse battery staple\n")
	var out, errOut bytes.Buffer
	if code := Run([]string{"scramble", "--out", dir}, pts, &out, &errOut); code != 0 {
		t.Fatalf("scramble at a real terminal: code %d\n%s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "horse") {
		t.Errorf("the secret was shown:\n%s", errOut.String())
	}
	got, errText, code := run(t, "", "unscramble", filepath.Join(dir, "secret.shard-1-of-2.oxs"), filepath.Join(dir, "secret.shard-2-of-2.oxs"))
	if code != 0 || strings.TrimSpace(got) != "correct horse battery staple" {
		t.Fatalf("unscramble: code %d, %q\n%s", code, got, errText)
	}
}
