// SPDX-License-Identifier: Apache-2.0

//go:build windows && !amd64

package hwrand

// now reads QueryPerformanceCounter, in units of 1/clockHz() seconds.
func now() int64 {
	return qpcNow()
}

// clockHz returns how many units of now there are in a second.
func clockHz() float64 {
	return qpcHz
}

const clockName = "QueryPerformanceCounter"
