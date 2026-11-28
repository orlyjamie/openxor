// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"math/rand/v2"
	"runtime"
	"testing"
)

// TestTicks checks that turning Go's nanoseconds back into ticks of Apple
// silicon's 24 MHz counter gives the counter's own count exactly. Go reports
// a count c as ⌊c · 125 / 3⌋ nanoseconds, so the time between two readings,
// in nanoseconds, is a nanosecond off now and then.
func TestTicks(t *testing.T) {
	goNanos := func(c uint64) uint64 { return c * 125 / 3 }
	for range 100000 {
		c0 := rand.Uint64N(1 << 50)
		c1 := c0 + rand.Uint64N(1<<20)
		if got := ticks(goNanos(c1)-goNanos(c0), 3, 125); got != c1-c0 {
			t.Fatalf("counts %d and %d: got %d ticks between them, want %d", c0, c1, got, c1-c0)
		}
	}
	for _, ns := range []uint64{0, 1, 1e9, 1 << 62} {
		if got := ticks(ns, 1, 1); got != ns {
			t.Fatalf("a clock that counts nanoseconds: %d became %d", ns, got)
		}
	}

	t.Logf("%s: the system counter ticks %.0f times a second; a nanosecond is %d/%d ticks", platform, counterHz, tickNum, tickDen)
	if runtime.GOARCH == "arm64" && tickDen == 1 {
		t.Fatal("openxor couldn't find how fast this Mac's system counter ticks, so it times jitter in nanoseconds")
	}
}
