// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import "os"

// modernConsole is always true outside Windows, where terminals draw the
// logo's block characters; TERM=dumb is checked separately.
func modernConsole(*os.File) bool { return true }
