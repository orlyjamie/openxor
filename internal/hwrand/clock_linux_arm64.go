// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"sync"
	"time"
)

// cntvct reads the processor's generic timer, CNTVCT_EL0, which every 64-bit
// Arm processor has. Linux lets programs read it, and on the few processors
// with an erratum that means it mustn't be read directly, Linux catches the
// read and answers it itself.
func cntvct() uint64

// now reads the generic timer, in ticks of 1/clockHz() seconds. Go's
// monotonic clock reads the same timer but turns it into nanoseconds, and
// where a tick isn't a whole number of nanoseconds, such as the 54 MHz timer
// of a Raspberry Pi 4 or 5 (about 18.5 ns), the time between two readings
// comes out a nanosecond longer or shorter depending only on where each
// reading fell. That is rounding, not noise, but it would make the timings
// look more varied than they are, and their estimates higher than the noise
// deserves.
func now() int64 {
	return int64(cntvct())
}

// clockHz returns how many units of now there are in a second, measured once
// against Go's monotonic clock over 20 ms. It is only used to report times.
var clockHz = sync.OnceValue(func() float64 {
	t0, c0 := time.Now(), cntvct()
	for time.Since(t0) < 20*time.Millisecond {
	}
	d, c1 := time.Since(t0), cntvct()
	return float64(c1-c0) / d.Seconds()
})

const clockName = "the processor's generic timer (CNTVCT_EL0)"
