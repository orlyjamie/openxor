// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"encoding/binary"
	"fmt"
)

// toeplitz multiplies n-bit blocks by a fixed m × n binary Toeplitz matrix
// over GF(2): y = T·x with T[i][j] = s[i − j + n − 1], for a seed s of
// n + m − 1 bits. Bit i of a byte string is bit i mod 8 of byte ⌊i/8⌋. n and m
// are multiples of 64. It is safe for concurrent use.
//
// Column j of T is the m seed bits starting at bit n − 1 − j, so T·x is the
// XOR of the columns for the input bits that are 1. hash does exactly that,
// 64 output bits at a time and four input bits at a time, from copies of the
// seed shifted by every bit offset from 0 to 63 so that each column starts on
// a word. It reads every input bit the same way whatever its value, so its
// timing doesn't depend on the noise.
type toeplitz struct {
	n, m    int
	shifted [64][]uint64 // shifted[r][q] holds seed bits r + 64q to r + 64q + 63
}

// seedBytes returns the number of seed bytes a toeplitz from n to m bits
// needs: (n + m) / 8, of which the last bit is not used.
func seedBytes(n, m int) int {
	return (n + m) / 8
}

func newToeplitz(seed []byte, n, m int) (*toeplitz, error) {
	if n <= 0 || m <= 0 || n%64 != 0 || m%64 != 0 {
		return nil, fmt.Errorf("hwrand: Toeplitz sizes %d and %d must be positive multiples of 64", n, m)
	}
	if len(seed) != seedBytes(n, m) {
		return nil, fmt.Errorf("hwrand: a Toeplitz hash from %d to %d bits needs %d seed bytes, not %d", n, m, seedBytes(n, m), len(seed))
	}
	words := (n + m) / 64
	s := make([]uint64, words)
	defer clear(s)
	for i := range s {
		s[i] = binary.LittleEndian.Uint64(seed[8*i:])
	}
	t := &toeplitz{n: n, m: m}
	for r := range 64 {
		row := make([]uint64, words-1)
		for q := range row {
			if r == 0 {
				row[q] = s[q]
			} else {
				row[q] = s[q]>>r | s[q+1]<<(64-r)
			}
		}
		t.shifted[r] = row
	}
	return t, nil
}

// hash sets out, m/8 bytes, to T·in, where in is n/8 bytes.
func (t *toeplitz) hash(out, in []byte) {
	mw := t.m / 64
	y := make([]uint64, mw)
	defer clear(y)
	for jw := range t.n / 64 {
		x := binary.LittleEndian.Uint64(in[8*jw:])
		for b := 0; b < 64; b += 4 {
			// Input bits b to b + 3 of this word, and their columns.
			o := t.n - 1 - (64*jw + b)
			m0 := -(x >> b & 1)
			m1 := -(x >> (b + 1) & 1)
			m2 := -(x >> (b + 2) & 1)
			m3 := -(x >> (b + 3) & 1)
			acc := y[:mw]
			c0 := t.column(o)[:len(acc)]
			c1 := t.column(o - 1)[:len(acc)]
			c2 := t.column(o - 2)[:len(acc)]
			c3 := t.column(o - 3)[:len(acc)]
			for w := range acc {
				acc[w] ^= c0[w]&m0 ^ c1[w]&m1 ^ c2[w]&m2 ^ c3[w]&m3
			}
		}
	}
	for w, v := range y {
		binary.LittleEndian.PutUint64(out[8*w:], v)
	}
}

// column returns the seed words starting at seed bit o, as many as there are.
func (t *toeplitz) column(o int) []uint64 {
	return t.shifted[o&63][o>>6:]
}
