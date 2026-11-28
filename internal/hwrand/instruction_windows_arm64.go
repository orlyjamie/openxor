// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"sync"

	"golang.org/x/sys/windows/registry"
)

// processors is where Windows records each processor core's ID registers.
// The value "CP 4030" is ID_AA64ISAR0_EL1 (op0 3, op1 0, CRn 0, CRm 6, op2 0);
// its bits 60 to 63 are 1 or more when the core has FEAT_RNG, and so RNDR and
// RNDRRS, which programs may then read.
const processors = `HARDWARE\DESCRIPTION\System\CentralProcessor`

var haveInstruction = sync.OnceValues(func() (bool, string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, processors, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false, "Windows didn't say whether this Arm processor has RNDRRS"
	}
	defer k.Close()
	cores, err := k.ReadSubKeyNames(-1)
	if err != nil || len(cores) == 0 {
		return false, "Windows didn't say whether this Arm processor has RNDRRS"
	}
	// Every core must have it, since openxor may run on any of them.
	for _, core := range cores {
		c, err := registry.OpenKey(k, core, registry.QUERY_VALUE)
		if err != nil {
			return false, "Windows didn't say whether this Arm processor has RNDRRS"
		}
		isar0, _, err := c.GetIntegerValue("CP 4030")
		c.Close()
		if err != nil {
			return false, "Windows didn't say whether this Arm processor has RNDRRS"
		}
		if isar0>>60 == 0 {
			return false, "this Arm processor has no RNDRRS instruction"
		}
	}
	return true, ""
})
