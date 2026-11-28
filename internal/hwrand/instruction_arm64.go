// SPDX-License-Identifier: Apache-2.0

package hwrand

const (
	instructionName  = "RNDRRS"
	instructionAbout = "the processor's built-in random number circuit"
)

// rndrrs reads the RNDRRS register once: a random number from a generator
// freshly reseeded from the processor's noise source. ok is false when the
// processor had no value ready. Call it only where haveInstruction says the
// processor has it.
func rndrrs() (v uint64, ok bool)

// seed64 returns 64 bits from RNDRRS, asking again while the processor says
// it has no value ready.
func seed64() (uint64, error) {
	if ok, _ := haveInstruction(); !ok {
		return 0, errNoSeed
	}
	for range seedTries {
		if v, ok := rndrrs(); ok {
			return v, nil
		}
	}
	return 0, errNoSeed
}
