// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !windows

package cli

// memory reports 0 for both figures, meaning unknown: openxor doesn't know how
// to ask this system how much memory it has.
func memory() (free, total uint64) {
	return 0, 0
}
