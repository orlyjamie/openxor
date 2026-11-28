// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !linux && !windows

package hwrand

import "runtime"

func haveInstruction() (bool, string) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return false, "Apple silicon doesn't offer programs a hardware random number instruction"
	}
	return false, "openxor doesn't know how to ask this system whether the processor has RNDRRS"
}
