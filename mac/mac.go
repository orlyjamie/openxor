// SPDX-License-Identifier: Apache-2.0

// Package mac implements openxor's one-time message authentication code: a
// Wegman–Carter polynomial MAC over the prime field p = 2^127 − 1.
//
// Every key must be used for exactly one message; openxor takes each key from
// fresh pad bytes that are never used again. With a one-time key, an attacker
// who sees one tagged message and submits one forgery of at most L 15-byte
// blocks succeeds with probability at most (L + 2) / 2^127, whatever their
// computing power. Each call to Verify is one forgery attempt: an attacker
// whose forgeries are checked q times against one key may succeed with up to q
// times that chance.
//
// See section 4.2 of the openxor white paper (https://openxor.com/whitepaper).
package mac

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

// KeySize is the number of pad bytes one key uses.
const KeySize = 32

// TagSize is the length of a tag in bytes.
const TagSize = 16

// BlockSize is the number of message bytes in each polynomial coefficient.
const BlockSize = 15

// ErrKeySize is returned when a key is not KeySize bytes long.
var ErrKeySize = errors.New("mac: key must be 32 bytes")

const mask63 = 1<<63 - 1

// elem is a field element in [0, p), stored as two 64-bit limbs.
type elem struct {
	lo uint64
	hi uint64
}

// canon reduces a value below 2^128 to [0, p) in constant time.
func canon(lo, hi uint64) elem {
	// x = (x mod 2^127) + (x >> 127), using 2^127 ≡ 1 (mod p).
	top := hi >> 63
	lo, c := bits.Add64(lo, top, 0)
	hi = hi&mask63 + c

	// Now x ≤ 2^127. Subtract p if x ≥ p.
	sLo, b := bits.Sub64(lo, ^uint64(0), 0)
	sHi, b2 := bits.Sub64(hi, mask63, b)
	m := b2 - 1 // all ones when there was no borrow, that is when x ≥ p
	return elem{lo ^ (m & (lo ^ sLo)), hi ^ (m & (hi ^ sHi))}
}

func add(a, b elem) elem {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, _ := bits.Add64(a.hi, b.hi, c)
	return canon(lo, hi)
}

// mul returns a·b mod p for a, b < 2^127.
func mul(a, b elem) elem {
	h00, l00 := bits.Mul64(a.lo, b.lo)
	h01, l01 := bits.Mul64(a.lo, b.hi)
	h10, l10 := bits.Mul64(a.hi, b.lo)
	h11, l11 := bits.Mul64(a.hi, b.hi)

	// 256-bit product t0 + t1·2^64 + t2·2^128 + t3·2^192.
	t0 := l00
	t1, c := bits.Add64(h00, l01, 0)
	t2, c2 := bits.Add64(h01, h10, c)
	t3 := h11 + c2
	t1, c = bits.Add64(t1, l10, 0)
	t2, c2 = bits.Add64(t2, l11, c)
	t3 += c2

	// product = A + B·2^127 with A < 2^127 and B < 2^127, so A + B < 2^128.
	bLo := t1>>63 | t2<<1
	bHi := t2>>63 | t3<<1
	lo, c := bits.Add64(t0, bLo, 0)
	hi, _ := bits.Add64(t1&mask63, bHi, c)
	return canon(lo, hi)
}

// load reads 16 little-endian key bytes as a field element. The top bit is
// cleared, and the value p itself becomes 0.
func load(b []byte) elem {
	return canon(binary.LittleEndian.Uint64(b[0:8]), binary.LittleEndian.Uint64(b[8:16])&mask63)
}

// Sum returns the tag for msg under key. key must be KeySize bytes and must
// never be used for any other message.
func Sum(msg, key []byte) ([TagSize]byte, error) {
	var tag [TagSize]byte
	if len(key) != KeySize {
		return tag, ErrKeySize
	}
	r := load(key[:16])
	s := load(key[16:])

	// Horner's rule: h = B1·r^L + B2·r^(L−1) + … + BL·r, where each block is
	// up to 15 message bytes followed by a 0x01 byte, read little-endian.
	var h elem
	var buf [16]byte
	for len(msg) > 0 {
		n := min(len(msg), BlockSize)
		clear(buf[:])
		copy(buf[:], msg[:n])
		buf[n] = 1
		block := elem{binary.LittleEndian.Uint64(buf[0:8]), binary.LittleEndian.Uint64(buf[8:16])}
		h = mul(add(h, block), r)
		msg = msg[n:]
	}
	clear(buf[:])

	t := add(h, s)
	binary.LittleEndian.PutUint64(tag[0:8], t.lo)
	binary.LittleEndian.PutUint64(tag[8:16], t.hi)
	return tag, nil
}

// Verify reports whether tag is the correct tag for msg under key. The
// comparison takes the same time whether or not the tag matches. Each call is
// one forgery attempt against key (see the package documentation).
func Verify(msg, key, tag []byte) bool {
	if len(tag) != TagSize {
		return false
	}
	want, err := Sum(msg, key)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(want[:], tag) == 1
}
