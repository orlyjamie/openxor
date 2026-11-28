// SPDX-License-Identifier: Apache-2.0

#include "textflag.h"

// func rdseed() (v uint64, ok bool)
TEXT ·rdseed(SB), NOSPLIT, $0-9
	// RDSEED AX, written out as its bytes (REX.W 0F C7 /7).
	BYTE $0x48; BYTE $0x0f; BYTE $0xc7; BYTE $0xf8
	// The carry flag says whether AX holds a value.
	SETCS ok+8(FP)
	MOVQ  AX, v+0(FP)
	RET
