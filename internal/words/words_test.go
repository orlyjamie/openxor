// SPDX-License-Identifier: Apache-2.0

package words

import (
	"strconv"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	if Count() != 7776 {
		t.Fatalf("word list has %d words, want 7776", Count())
	}
	seen := map[string]bool{}
	for _, w := range list() {
		if w == "" || seen[w] || strings.ContainsAny(w, " \t\r") {
			t.Fatalf("bad or duplicate word %q", w)
		}
		seen[w] = true
	}
}

func TestPickupCode(t *testing.T) {
	codes := map[string]bool{}
	for range 200 {
		code, err := PickupCode()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(code)
		if len(f) != 5 {
			t.Fatalf("pickup code %q should have four words and a number", code)
		}
		if n, err := strconv.Atoi(f[4]); err != nil || n < 10 || n > 99 {
			t.Fatalf("pickup code %q should end in a number from 10 to 99", code)
		}
		if Normalize(code) != code {
			t.Fatalf("pickup code %q is not in normal form", code)
		}
		codes[code] = true
	}
	if len(codes) < 199 {
		t.Fatal("pickup codes repeat far more often than chance")
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize("  Maple   ORBIT river\t42 \n"); got != "maple orbit river 42" {
		t.Fatalf("got %q", got)
	}
}
