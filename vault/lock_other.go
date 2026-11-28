// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package vault

import "os"

// lockFile does nothing on systems where openxor doesn't know how to lock a
// file, so two programs there can open the same vault at once.
func lockFile(*os.File, bool) error { return nil }

func unlockFile(*os.File) {}
