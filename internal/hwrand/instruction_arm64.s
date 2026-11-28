// SPDX-License-Identifier: Apache-2.0

#include "textflag.h"

// func rndrrs() (v uint64, ok bool)
TEXT ·rndrrs(SB), NOSPLIT, $0-9
	// MRS R0, RNDRRS (S3_3_C2_C4_1), written out as its encoding.
	WORD $0xd53b2420
	// The Z flag is set, and R0 is 0, when no value was ready.
	CSET NE, R1
	MOVD R0, v+0(FP)
	MOVB R1, ok+8(FP)
	RET
