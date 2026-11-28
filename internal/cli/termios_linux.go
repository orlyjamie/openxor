// SPDX-License-Identifier: Apache-2.0

package cli

import "golang.org/x/sys/unix"

// The requests that read and change a terminal's settings.
const (
	ioctlGetTermios = unix.TCGETS
	ioctlSetTermios = unix.TCSETS
)
