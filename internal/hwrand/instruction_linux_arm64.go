// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"sync"

	"golang.org/x/sys/unix"
)

// Linux reports FEAT_RNG, and so RNDR and RNDRRS, as HWCAP2_RNG in the
// auxiliary vector, and only when every core has it.
const (
	atHWCAP2  = 26
	hwcap2RNG = 1 << 16
)

var haveInstruction = sync.OnceValues(func() (bool, string) {
	auxv, err := unix.Auxv()
	if err != nil {
		return false, "Linux didn't say whether this Arm processor has RNDRRS"
	}
	for _, kv := range auxv {
		if kv[0] == atHWCAP2 {
			if kv[1]&hwcap2RNG != 0 {
				return true, ""
			}
			break
		}
	}
	return false, "this Arm processor has no RNDRRS instruction, or Linux doesn't let programs use it"
})
