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
// Assumed min-entropy. A Reader's cutoffs assume full entropy: H = 8 bits of
// min-entropy per byte, which is what the operating system's generator
// (crypto/rand) is designed to give, and what a conditioned hardware source
// gives. A raw noise source with less entropy needs its own, higher cutoffs:
// a Tester computes them for any H from 1/4 to 8 bits per byte.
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
// C = 1 + ⌈−log2(α) / H⌉, which is 1 + ⌈64 / 8⌉ = 9 for full entropy: the
// same byte value coming 9 times in a row fails.
//
// Adaptive proportion test (section 4.4.2). The bytes are split into windows
// of W = 512, the window SP 800-90B gives for samples wider than one bit. The
// cutoff C is the smallest count that working randomness reaches with
// probability at most 2^−64, when each of the other 511 bytes matches the
// window's first byte with probability 2^−H. For full entropy C = 27: the
// window's first byte coming 27 times in the window, counting itself, fails;
// the binomial tail is about 2^−66.0 at 27 and 2^−62.2 at 26. SP 800-90B's
// formula 1 + CRITBINOM(W, 2^−H, 1 − α) gives 26, because it does not count
// the window's first byte as one of the matches.
//
// This package also estimates how much min-entropy a sequence of samples has,
// with two of the estimators of SP 800-90B section 6.3: the most common value
// estimate and the lag prediction estimate. openxor uses them to decide
// whether a raw noise source gives at least the min-entropy it assumes.
package entropy

import (
	"errors"
	"fmt"
	"io"
	"math"
)

// MinEntropy is the min-entropy, in bits per byte, that a Reader's cutoffs assume.
const MinEntropy = 8

// RepetitionCutoff is a Reader's repetition count test cutoff: the same byte
// value coming this many times in a row fails.
const RepetitionCutoff = 9

// Window is the number of bytes in each window of the adaptive proportion test.
const Window = 512

// ProportionCutoff is a Reader's adaptive proportion test cutoff: a window's
// first byte coming this many times in the window, counting itself, fails.
const ProportionCutoff = 27

// alphaBits is −log2(α), the false alarm rate the cutoffs allow.
const alphaBits = 64

// ErrHealth is wrapped by the error a Reader or Tester returns once a health
// test has failed. The full error says which test failed and why.
var ErrHealth = errors.New("entropy: the random bytes failed a health test")

// Reader passes bytes through from another reader, checking each one with the
// repetition count test and the adaptive proportion test, assuming full entropy.
type Reader struct {
	src io.Reader
	err error
	t   *Tester
}

// NewReader returns a Reader that checks every byte read from src.
func NewReader(src io.Reader) *Reader {
	return &Reader{src: src, t: NewTester(MinEntropy)}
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
	if failed := r.t.Check(p[:n]); failed != nil {
		clear(p[:n])
		r.err = failed
		return 0, failed
	}
	return n, err
}

// Tester runs the repetition count test and the adaptive proportion test over
// a sequence of 8-bit samples, with cutoffs for an assumed min-entropy per
// sample. Once a test has failed, Check returns the same error every time.
type Tester struct {
	h          float64
	repCutoff  int
	propCutoff int
	err        error
	n          uint64
	last       byte
	run        int
	first      byte
	count      int
	seen       int
}

// NewTester returns a Tester whose cutoffs assume h bits of min-entropy per
// byte. It panics unless 1/4 ≤ h ≤ 8: below 1/4 bit, a stuck source would not
// fail the adaptive proportion test reliably enough within one window.
func NewTester(h float64) *Tester {
	return &Tester{h: h, repCutoff: RepetitionCutoffFor(h), propCutoff: ProportionCutoffFor(h)}
}

// Cutoffs returns the repetition count and adaptive proportion cutoffs.
func (t *Tester) Cutoffs() (repetition, proportion int) {
	return t.repCutoff, t.propCutoff
}

// Check runs both tests over b, the next samples, and returns an error that
// wraps ErrHealth at the first failure.
func (t *Tester) Check(b []byte) error {
	if t.err != nil {
		return t.err
	}
	for _, x := range b {
		t.n++

		// Repetition count test: how many times in a row has x come?
		if t.run > 0 && x == t.last {
			t.run++
			if t.run >= t.repCutoff {
				t.err = fmt.Errorf("%w: the byte 0x%02x came %d times in a row (at byte %d), "+
					"which working randomness does at most once in 2^64 tries "+
					"(repetition count test, NIST SP 800-90B section 4.4.1)", ErrHealth, x, t.run, t.n)
				return t.err
			}
		} else {
			t.last, t.run = x, 1
		}

		// Adaptive proportion test: how many times has the window's first byte come in it?
		if t.seen == 0 {
			t.first, t.count = x, 1
		} else if x == t.first {
			t.count++
			if t.count >= t.propCutoff {
				t.err = fmt.Errorf("%w: the byte 0x%02x came %d times within %d bytes (at byte %d), "+
					"which working randomness does less than once in 2^64 tries "+
					"(adaptive proportion test, NIST SP 800-90B section 4.4.2)", ErrHealth, x, t.count, Window, t.n)
				return t.err
			}
		}
		t.seen = (t.seen + 1) % Window
	}
	return nil
}

func checkH(h float64) {
	if !(h >= 0.25 && h <= 8) {
		panic(fmt.Sprintf("entropy: assumed min-entropy %v is outside 1/4 to 8 bits per byte", h))
	}
}

// RepetitionCutoffFor returns the repetition count test cutoff for h bits of
// min-entropy per byte: C = 1 + ⌈64 / h⌉.
func RepetitionCutoffFor(h float64) int {
	checkH(h)
	return 1 + int(math.Ceil(alphaBits/h))
}

// ProportionCutoffFor returns the adaptive proportion test cutoff for h bits
// of min-entropy per byte: the smallest count C, counting the window's first
// byte, that working randomness reaches with probability at most 2^−64.
func ProportionCutoffFor(h float64) int {
	checkH(h)
	p := math.Exp2(-h)
	for c := 2; c <= Window; c++ {
		// The first byte counts once by itself, so a count of c means c − 1
		// of the other Window − 1 bytes matched it.
		if BinomialTailLog2(Window-1, c-1, p) <= -alphaBits {
			return c
		}
	}
	return Window + 1 // never reached for h ≥ 1/4
}

// BinomialTailLog2 returns log2 P(X ≥ k) for X binomial with n trials and
// success probability p, computed in log space so that tiny tails don't
// underflow.
func BinomialTailLog2(n, k int, p float64) float64 {
	if k <= 0 {
		return 0
	}
	if k > n {
		return math.Inf(-1)
	}
	lp, lq := math.Log(p), math.Log1p(-p)
	lgn, _ := math.Lgamma(float64(n + 1))
	terms := make([]float64, 0, n-k+1)
	top := math.Inf(-1)
	for i := k; i <= n; i++ {
		a, _ := math.Lgamma(float64(i + 1))
		b, _ := math.Lgamma(float64(n - i + 1))
		t := lgn - a - b + float64(i)*lp + float64(n-i)*lq
		terms = append(terms, t)
		top = max(top, t)
	}
	sum := 0.0
	for _, t := range terms {
		sum += math.Exp(t - top)
	}
	return (top + math.Log(sum)) / math.Ln2
}

// z is the 99% upper confidence bound multiplier SP 800-90B uses.
const z = 2.576

// MostCommonValue returns the most common value estimate of SP 800-90B
// section 6.3.1, in bits of min-entropy per sample, for 8-bit samples: an
// upper bound on how often the commonest byte value comes, turned into bits.
// It looks only at how often each value comes, not at their order.
func MostCommonValue(s []byte) float64 {
	if len(s) < 2 {
		return 0
	}
	var counts [256]int
	top := 0
	for _, x := range s {
		counts[x]++
		top = max(top, counts[x])
	}
	l := float64(len(s))
	p := float64(top) / l
	pu := min(1, p+z*math.Sqrt(p*(1-p)/(l-1)))
	return -math.Log2(pu)
}

// LagPrediction returns the lag prediction estimate of SP 800-90B section
// 6.3.8, in bits of min-entropy per sample, for 8-bit samples. It predicts
// each sample to equal the one d samples before it, for whichever lag d from
// 1 to 128 has predicted best so far, so it catches sequences that repeat
// themselves, which the most common value estimate cannot see.
func LagPrediction(s []byte) float64 {
	const lags = 128
	if len(s) < 3 {
		return 0
	}
	var score [lags + 1]int
	winner := 1
	correct, run, longest := 0, 0, 0
	for i := 1; i < len(s); i++ {
		if winner <= i && s[i-winner] == s[i] {
			correct++
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
		for d := 1; d <= lags && d <= i; d++ {
			if s[i-d] == s[i] {
				score[d]++
				if score[d] >= score[winner] {
					winner = d
				}
			}
		}
	}
	n := float64(len(s) - 1)
	var global float64
	if correct == 0 {
		global = 1 - math.Pow(0.01, 1/n)
	} else {
		p := float64(correct) / n
		global = min(1, p+z*math.Sqrt(p*(1-p)/(n-1)))
	}
	local := localPrediction(len(s)-1, longest+1)
	return -math.Log2(max(global, local, 1.0/256))
}

// localPrediction solves SP 800-90B equation (section 6.3.7, step 9) for the
// success probability p at which the longest run of correct predictions in n
// tries is shorter than r with probability 0.99.
func localPrediction(n, r int) float64 {
	// noRun returns the probability that n tries with success probability p
	// have no run of r successes, using the approximation SP 800-90B gives.
	noRun := func(p float64) float64 {
		q := 1 - p
		x := 1.0
		for range 10 {
			x = 1 + q*math.Pow(p, float64(r))*math.Pow(x, float64(r+1))
		}
		num := 1 - p*x
		den := (float64(r+1) - float64(r)*x) * q
		if num <= 0 || den <= 0 || math.IsNaN(x) || math.IsInf(x, 0) {
			return 0
		}
		return math.Exp(math.Log(num) - math.Log(den) - float64(n+1)*math.Log(x))
	}
	lo, hi := 0.0, 1.0
	for range 100 {
		mid := (lo + hi) / 2
		if noRun(mid) > 0.99 {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}

// Estimate returns the smaller of the most common value estimate and the lag
// prediction estimate, in bits of min-entropy per sample.
func Estimate(s []byte) float64 {
	return min(MostCommonValue(s), LagPrediction(s))
}
