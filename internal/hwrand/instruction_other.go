// SPDX-License-Identifier: Apache-2.0

//go:build !amd64 && !arm64

package hwrand

const (
	instructionName  = ""
	instructionAbout = ""
)

func haveInstruction() (bool, string) {
	return false, "openxor doesn't know a noise instruction for this kind of processor"
}

func seed64() (uint64, error) {
	return 0, errNoSeed
}
