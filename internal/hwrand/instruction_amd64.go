// SPDX-License-Identifier: Apache-2.0

package hwrand

import "golang.org/x/sys/cpu"

const (
	instructionName  = "RDSEED"
	instructionAbout = "the processor's built-in circuit that turns electrical noise into random bits"
)

// rdseed runs the RDSEED instruction once. ok is false when the processor
// had no value ready.
func rdseed() (v uint64, ok bool)

func haveInstruction() (bool, string) {
	if cpu.X86.HasRDSEED {
		return true, ""
	}
	return false, "this processor has no RDSEED instruction"
}

// seed64 returns 64 bits from RDSEED, asking again while the processor says
// it has no value ready, as Intel and AMD recommend.
func seed64() (uint64, error) {
	for range seedTries {
		if v, ok := rdseed(); ok {
			return v, nil
		}
	}
	return 0, errNoSeed
}
