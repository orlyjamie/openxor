// SPDX-License-Identifier: Apache-2.0

// Package entropy checks random bytes as they are read, with the two
// continuous health tests of NIST SP 800-90B section 4.4: the repetition count
// test and the adaptive proportion test. Each byte is one 8-bit sample.
//
// The tests catch a source of randomness that has broken down, such as one
// stuck on a single value or one that keeps coming back to a few values. They
// cannot show that the bytes are unpredictable: the output of a deterministic
// generator passes them. A Reader stops at the first failure. It never hands
// out the bytes that failed, and from then on it returns only the error.
//
// Assumed min-entropy. The cutoffs assume full entropy: H = 8 bits of
// min-entropy per byte, which is what the operating system's generator
// (crypto/rand) is designed to give, and what a conditioned hardware source
// gives. A raw noise source with less entropy needs its own, higher cutoffs.
//
// False alarms. Working randomness fails a test with probability at most
// α = 2^−64: per byte for the repetition count test, and per 512-byte window
// for the adaptive proportion test. SP 800-90B suggests α between 2^−40 and
// 2^−20 for a noise source. openxor reads gigabytes at a time, and a false
// alarm stops openxor generate, so it uses a smaller α: at 2^−40, about one in
// 500 pairs of 1 GB pads would stop for no reason; at 2^−64, fewer than one in
// a billion do.
//
// Repetition count test (section 4.4.1). The cutoff is
// C = 1 + ⌈−log2(α) / H⌉ = 1 + ⌈64 / 8⌉ = 9: the same byte value coming 9
// times in a row fails.
//
// Adaptive proportion test (section 4.4.2). The bytes are split into windows
// of W = 512, the window SP 800-90B gives for samples wider than one bit. The
// cutoff is C = 27: the window's first byte coming 27 times in the window,
// counting itself, fails. 27 is the smallest count that working randomness
// reaches with probability at most 2^−64, when each of the other 511 bytes
// matches the first with probability 2^−8: the binomial tail is about 2^−66.0
// at 27 and 2^−62.2 at 26. SP 800-90B's formula 1 + CRITBINOM(W, 2^−H, 1 − α)
// gives 26, because it does not count the window's first byte as one of the
// matches.
package entropy

import (
	"errors"
	"fmt"
	"io"
)

// MinEntropy is the min-entropy, in bits per byte, that the cutoffs assume.
const MinEntropy = 8

// RepetitionCutoff is the repetition count test's cutoff: the same byte value
// coming this many times in a row fails.
const RepetitionCutoff = 9

// Window is the number of bytes in each window of the adaptive proportion test.
const Window = 512

// ProportionCutoff is the adaptive proportion test's cutoff: a window's first
// byte coming this many times in the window, counting itself, fails.
const ProportionCutoff = 27

// ErrHealth is wrapped by the error a Reader returns once a health test has
// failed. The full error says which test failed and why.
var ErrHealth = errors.New("entropy: the random bytes failed a health test")

// Reader passes bytes through from another reader, checking each one with the
// repetition count test and the adaptive proportion test.
type Reader struct {
	src   io.Reader
	err   error
	n     uint64
	last  byte
	run   int
	first byte
	count int
	seen  int
}

// NewReader returns a Reader that checks every byte read from src.
func NewReader(src io.Reader) *Reader {
	return &Reader{src: src}
}

// Read reads from the source and checks every byte before returning it. If a
// test fails, Read clears p, returns 0 and an error that wraps ErrHealth, and
// returns the same error from every later call. Errors from the source are
// passed through.
func (r *Reader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.src.Read(p)
	if failed := r.check(p[:n]); failed != nil {
		clear(p[:n])
		r.err = failed
		return 0, failed
	}
	return n, err
}

// check runs both tests over b, the next bytes from the source.
func (r *Reader) check(b []byte) error {
	for _, x := range b {
		r.n++

		// Repetition count test: how many times in a row has x come?
		if r.run > 0 && x == r.last {
			r.run++
			if r.run >= RepetitionCutoff {
				return fmt.Errorf("%w: the byte 0x%02x came %d times in a row (at byte %d), "+
					"which working randomness does about once in 2^64 tries "+
					"(repetition count test, NIST SP 800-90B section 4.4.1)", ErrHealth, x, r.run, r.n)
			}
		} else {
			r.last, r.run = x, 1
		}

		// Adaptive proportion test: how many times has the window's first byte come in it?
		if r.seen == 0 {
			r.first, r.count = x, 1
		} else if x == r.first {
			r.count++
			if r.count >= ProportionCutoff {
				return fmt.Errorf("%w: the byte 0x%02x came %d times within %d bytes (at byte %d), "+
					"which working randomness does less than once in 2^64 tries "+
					"(adaptive proportion test, NIST SP 800-90B section 4.4.2)", ErrHealth, x, r.count, Window, r.n)
			}
		}
		r.seen = (r.seen + 1) % Window
	}
	return nil
}
