// SPDX-License-Identifier: Apache-2.0

package hwrand

import "sync"

// rdtsc reads the processor's time-stamp counter, which every x86-64
// processor has and Windows lets programs read.
func rdtsc() uint64

// now reads the time-stamp counter, in units of 1/clockHz() seconds. On
// Windows, QueryPerformanceCounter moves only every 100 ns, so short tasks
// take a whole number of a few ticks and their timings vary too little; the
// time-stamp counter moves every processor clock cycle, as Go's monotonic
// clock does on Linux and macOS, where it is read the same way.
func now() int64 {
	return int64(rdtsc())
}

// clockHz returns how many units of now there are in a second, measured once
// against QueryPerformanceCounter over 20 ms. It is only used to report times.
var clockHz = sync.OnceValue(func() float64 {
	q0, t0 := qpcNow(), rdtsc()
	for float64(qpcNow()-q0) < qpcHz/50 {
	}
	q1, t1 := qpcNow(), rdtsc()
	return float64(t1-t0) / (float64(q1-q0) / qpcHz)
})

const clockName = "the processor's time-stamp counter (RDTSC)"
