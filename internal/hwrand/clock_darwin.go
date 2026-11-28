// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"encoding/binary"
	"math/bits"
	"time"

	"golang.org/x/sys/unix"
)

var epoch = time.Now()

// counterHz is how often the system counter behind Go's monotonic clock
// ticks, as macOS reports it: 24 MHz on Apple silicon Macs, and 1 GHz on Intel
// Macs, whose clock already counts in nanoseconds. A nanosecond is tickNum /
// tickDen ticks.
var counterHz, tickNum, tickDen = systemCounter()

func systemCounter() (hz float64, num, den uint64) {
	var f uint64
	b, err := unix.SysctlRaw("hw.tbfrequency")
	switch {
	case err != nil:
	case len(b) == 8:
		f = binary.LittleEndian.Uint64(b)
	case len(b) == 4:
		f = uint64(binary.LittleEndian.Uint32(b))
	}
	if f == 0 || f >= 1e9 {
		return 1e9, 1, 1
	}
	g := gcd(f, 1e9)
	return float64(f), f / g, 1e9 / g
}

func gcd(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// now reads the system counter through Go's monotonic clock, in ticks of
// 1/clockHz() seconds. On Apple silicon Go turns each reading of the 24 MHz
// counter into nanoseconds, rounding down, so the time between two readings
// comes out a whole number of ticks of about 41.67 ns, give or take a
// nanosecond that depends only on where each reading fell. That nanosecond is
// rounding, not noise, but it would make the timings look more varied than
// they are, and their estimates higher than the noise deserves. Turning the
// nanoseconds back into ticks, to the nearest, gives the counter's own count
// exactly, since Go's rounding is never more than a nanosecond.
func now() int64 {
	return int64(ticks(uint64(time.Since(epoch)), tickNum, tickDen))
}

// ticks turns ns nanoseconds into ticks of a counter for which a nanosecond
// is num / den ticks, to the nearest tick.
func ticks(ns, num, den uint64) uint64 {
	hi, lo := bits.Mul64(ns, num)
	lo, carry := bits.Add64(lo, den/2, 0)
	q, _ := bits.Div64(hi+carry, lo, den)
	return q
}

// clockHz returns how many units of now there are in a second.
func clockHz() float64 {
	return counterHz
}

const clockName = "the system counter, through Go's monotonic clock"
