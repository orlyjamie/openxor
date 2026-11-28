// SPDX-License-Identifier: Apache-2.0

package cli

import "golang.org/x/sys/unix"

// memory reports how much memory the computer has, in bytes. macOS doesn't give
// a simple figure for free memory, so free is always 0, meaning unknown.
func memory() (free, total uint64) {
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0, 0
	}
	return 0, total
}
