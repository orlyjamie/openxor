// SPDX-License-Identifier: Apache-2.0

#include "textflag.h"

// func cntvct() uint64
TEXT ·cntvct(SB), NOSPLIT, $0-8
	// ISB, so that the timer isn't read ahead of the instructions before it,
	// as Linux does too, then MRS R0, CNTVCT_EL0 (S3_3_C14_C0_2), both
	// written out as their encodings.
	WORD $0xd5033fdf
	WORD $0xd53be040
	MOVD R0, ret+0(FP)
	RET
