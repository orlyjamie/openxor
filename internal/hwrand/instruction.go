// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"encoding/binary"
	"errors"
)

// seedTries is how many times openxor asks the noise instruction for a value
// before giving up. Intel and AMD say RDSEED can run out for a moment when
// it is asked often, and should then simply be asked again. Some virtual
// machines report RNDRRS but never give a value from it; openxor then
// refuses the source.
const seedTries = 100000

// errNoSeed means the noise instruction gave no value after seedTries tries.
var errNoSeed = errors.New("it gave no random number, though asked 100,000 times in a row")

// instruction returns the processor's noise instruction as a source, or nil
// if this computer has none that openxor can use.
func instruction() *Source {
	if ok, _ := haveInstruction(); !ok {
		return nil
	}
	s := newSource(instructionName, instructionAbout, instructionRate, instructionRate, 1, 1024, 16<<10)
	s.open = func() (collector, error) { return instructionCollector{}, nil }
	return s
}

// NoInstruction says why this computer has no processor noise instruction
// that openxor can use, or returns "" if it has one.
func NoInstruction() string {
	_, why := haveInstruction()
	return why
}

type instructionCollector struct{}

func (instructionCollector) fill(b []byte) error {
	for i := 0; i+8 <= len(b); i += 8 {
		v, err := seed64()
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint64(b[i:], v)
	}
	return nil
}

func (instructionCollector) close() error { return nil }
