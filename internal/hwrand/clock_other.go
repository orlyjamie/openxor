// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !darwin && !(linux && arm64)

package hwrand

import "time"

var epoch = time.Now()

// now reads the finest clock openxor can use for timing jitter, in units of
// 1/clockHz() seconds: here Go's monotonic clock, in nanoseconds. On x86-64
// Linux it counts at the processor's time-stamp counter, which ticks faster
// than once a nanosecond.
func now() int64 {
	return int64(time.Since(epoch))
}

// clockHz returns how many units of now there are in a second.
func clockHz() float64 {
	return 1e9
}

const clockName = "Go's monotonic clock"
