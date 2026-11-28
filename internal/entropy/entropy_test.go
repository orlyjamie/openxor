// SPDX-License-Identifier: Apache-2.0

package entropy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"openxor.com/vault"
)

// readAll reads b through a Reader one byte at a time, and returns how many
// bytes came out before the first error.
func readAll(b []byte) (int, error) {
	got, err := io.ReadAll(NewReader(iotest.OneByteReader(bytes.NewReader(b))))
	return len(got), err
}

func TestRandomPasses(t *testing.T) {
	r := NewReader(rand.Reader)
	buf := make([]byte, 1<<20)
	for range 16 {
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepetition(t *testing.T) {
	ok := append(bytes.Repeat([]byte{7}, RepetitionCutoff-1), 1, 7, 7)
	if _, err := readAll(ok); err != nil {
		t.Fatalf("%d equal bytes in a row should pass: %v", RepetitionCutoff-1, err)
	}
	n, err := readAll(bytes.Repeat([]byte{7}, 100))
	if !errors.Is(err, ErrHealth) || !strings.Contains(err.Error(), "times in a row") {
		t.Fatalf("a stuck source should fail the repetition count test, got %v", err)
	}
	if n != RepetitionCutoff-1 {
		t.Fatalf("the test should stop at byte %d, but %d bytes came out", RepetitionCutoff, n)
	}
}

// window returns one adaptive proportion test window whose first byte, 0,
// comes times times, never twice in a row.
func window(times int) []byte {
	b := make([]byte, Window)
	for i := range b {
		b[i] = byte(1 + i%250)
	}
	for i := range times {
		b[10*i] = 0
	}
	return b
}

func TestProportion(t *testing.T) {
	if _, err := readAll(window(ProportionCutoff - 1)); err != nil {
		t.Fatalf("a window with its first byte %d times should pass: %v", ProportionCutoff-1, err)
	}
	// The count starts again in each window.
	if _, err := readAll(append(window(ProportionCutoff-1), window(ProportionCutoff-1)...)); err != nil {
		t.Fatalf("two windows that each pass should pass: %v", err)
	}
	n, err := readAll(window(ProportionCutoff))
	if !errors.Is(err, ErrHealth) || !strings.Contains(err.Error(), "within 512 bytes") {
		t.Fatalf("a window with its first byte %d times should fail, got %v", ProportionCutoff, err)
	}
	if want := 10 * (ProportionCutoff - 1); n != want {
		t.Fatalf("the test should stop at byte %d, but %d bytes came out", want+1, n)
	}
	// A source that switches between two values never repeats a byte, but fails.
	if _, err := readAll(bytes.Repeat([]byte{0x55, 0xaa}, 1000)); !errors.Is(err, ErrHealth) {
		t.Fatalf("a source of two values should fail, got %v", err)
	}
}

func TestFailsClosed(t *testing.T) {
	src := io.MultiReader(bytes.NewReader(bytes.Repeat([]byte{9}, 20)), rand.Reader)
	r := NewReader(src)
	buf := make([]byte, 20)
	n, err := r.Read(buf)
	if n != 0 || !errors.Is(err, ErrHealth) {
		t.Fatalf("got %d bytes and %v, want 0 and a health test failure", n, err)
	}
	if !bytes.Equal(buf, make([]byte, 20)) {
		t.Fatal("the bytes that failed were left in the buffer")
	}
	// Good bytes after a failure are not passed on.
	for range 3 {
		if n, err2 := r.Read(buf); n != 0 || err2 != err {
			t.Fatalf("after a failure: got %d bytes and %v, want 0 and the same error", n, err2)
		}
	}
}

func TestSourceErrors(t *testing.T) {
	boom := errors.New("boom")
	if _, err := io.ReadFull(NewReader(iotest.ErrReader(boom)), make([]byte, 10)); !errors.Is(err, boom) || errors.Is(err, ErrHealth) {
		t.Fatalf("got %v, want the source's error", err)
	}
	if _, err := io.ReadFull(NewReader(bytes.NewReader([]byte{1, 2, 3})), make([]byte, 10)); err != io.ErrUnexpectedEOF {
		t.Fatalf("got %v, want io.ErrUnexpectedEOF", err)
	}
}

// TestCutoffs recomputes the cutoffs from the assumed min-entropy and α = 2^−64.
func TestCutoffs(t *testing.T) {
	if want := 1 + (64+MinEntropy-1)/MinEntropy; RepetitionCutoff != want {
		t.Errorf("repetition count cutoff %d, want 1 + ⌈64 / %d⌉ = %d", RepetitionCutoff, MinEntropy, want)
	}

	// With X the number of the other 511 bytes in a window that match its
	// first byte, X is binomial with n = 511 and p = 2^−8. tail(k) returns
	// P(X ≥ k) · 256^511, which is a whole number.
	const n = Window - 1
	tail := func(k int) *big.Int {
		sum := new(big.Int)
		for i := k; i <= n; i++ {
			term := new(big.Int).Binomial(n, int64(i))
			term.Mul(term, new(big.Int).Exp(big.NewInt(255), big.NewInt(int64(n-i)), nil))
			sum.Add(sum, term)
		}
		return sum
	}
	// P(X ≥ k) ≤ 2^−64 exactly when tail(k) · 2^64 ≤ 256^511.
	limit := new(big.Int).Lsh(big.NewInt(1), 8*n)
	atMostAlpha := func(k int) bool {
		return new(big.Int).Lsh(tail(k), 64).Cmp(limit) <= 0
	}
	// The window's first byte counts once by itself, so a count of C means X = C − 1.
	if !atMostAlpha(ProportionCutoff - 1) {
		t.Errorf("adaptive proportion cutoff %d: false alarms are more likely than 2^-64", ProportionCutoff)
	}
	if atMostAlpha(ProportionCutoff - 2) {
		t.Errorf("adaptive proportion cutoff %d: %d would also keep false alarms below 2^-64", ProportionCutoff, ProportionCutoff-1)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestMakePairStops checks that making a pair of vaults stops, and records no
// contact, when the randomness fails a health test.
func TestMakePairStops(t *testing.T) {
	dir := t.TempDir()
	s := vault.Settings{MemoryKiB: 64, Passes: 1, Lanes: 1}
	a, err := vault.Create(filepath.Join(dir, "jamie.oxv"), []byte("jamie's password"), s, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := vault.Create(filepath.Join(dir, "sam.oxv"), []byte("maple orbit river 42"), s, true)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	err = vault.MakePair(a, b, "sam", "jamie", 4096, 4096, NewReader(zeros{}), 0)
	if !errors.Is(err, ErrHealth) {
		t.Fatalf("MakePair with a stuck source: got %v, want a health test failure", err)
	}
	if len(a.Contacts()) != 0 || len(b.Contacts()) != 0 {
		t.Fatal("a contact was recorded although the randomness failed")
	}
	// The same vaults still work with good randomness.
	if err := vault.MakePair(a, b, "sam", "jamie", 4096, 4096, NewReader(rand.Reader), 0); err != nil {
		t.Fatal(err)
	}
}

// exactTail returns P(X ≥ k), for X binomial with n trials and success
// probability p, in high-precision arithmetic.
func exactTail(n, k int, p *big.Float) *big.Float {
	const prec = 512
	one := new(big.Float).SetPrec(prec).SetInt64(1)
	q := new(big.Float).SetPrec(prec).Sub(one, p)
	sum := new(big.Float).SetPrec(prec)
	for i := k; i <= n; i++ {
		term := new(big.Float).SetPrec(prec).SetInt(new(big.Int).Binomial(int64(n), int64(i)))
		for range i {
			term.Mul(term, p)
		}
		for range n - i {
			term.Mul(term, q)
		}
		sum.Add(sum, term)
	}
	return sum
}

// TestCutoffsFor checks the cutoffs computed for each assumed min-entropy
// against exact binomial tails, and against the fixed cutoffs a Reader uses.
func TestCutoffsFor(t *testing.T) {
	if RepetitionCutoffFor(MinEntropy) != RepetitionCutoff || ProportionCutoffFor(MinEntropy) != ProportionCutoff {
		t.Fatalf("for full entropy the cutoffs are %d and %d, want %d and %d",
			RepetitionCutoffFor(MinEntropy), ProportionCutoffFor(MinEntropy), RepetitionCutoff, ProportionCutoff)
	}
	const prec = 512
	alpha := new(big.Float).SetPrec(prec).SetMantExp(big.NewFloat(1), -64)
	for _, h := range []float64{0.5, 1, 2, 4, 8} {
		// p = 2^−h, exactly, for whole numbers and halves.
		p := new(big.Float).SetPrec(prec).SetMantExp(big.NewFloat(1), -int(h))
		if h != float64(int(h)) {
			half := new(big.Float).SetPrec(prec).Sqrt(new(big.Float).SetPrec(prec).SetFloat64(0.5))
			p.Mul(p, half)
		}
		c := ProportionCutoffFor(h)
		if exactTail(Window-1, c-1, p).Cmp(alpha) > 0 {
			t.Errorf("h = %v: adaptive proportion cutoff %d allows false alarms more often than 2^-64", h, c)
		}
		if exactTail(Window-1, c-2, p).Cmp(alpha) <= 0 {
			t.Errorf("h = %v: adaptive proportion cutoff %d is not the smallest; %d also works", h, c, c-1)
		}
		r := RepetitionCutoffFor(h)
		if float64(r-1)*h < 64 || float64(r-2)*h >= 64 {
			t.Errorf("h = %v: repetition count cutoff %d, want 1 + ⌈64 / h⌉", h, r)
		}
		t.Logf("h = %v bits per byte: repetition count cutoff %d, adaptive proportion cutoff %d of %d", h, r, c, Window)
	}
}

func TestTester(t *testing.T) {
	for _, h := range []float64{0.5, 2, 4} {
		tt := NewTester(h)
		rep, prop := tt.Cutoffs()
		// A stuck source fails the repetition count test at its cutoff.
		if err := tt.Check(bytes.Repeat([]byte{0x42}, rep-1)); err != nil {
			t.Fatalf("h = %v: %d equal bytes should pass: %v", h, rep-1, err)
		}
		err := tt.Check([]byte{0x42})
		if !errors.Is(err, ErrHealth) || !strings.Contains(err.Error(), "times in a row") {
			t.Fatalf("h = %v: equal byte number %d should fail, got %v", h, rep, err)
		}
		if err2 := tt.Check([]byte{1, 2, 3}); err2 != err {
			t.Fatalf("h = %v: after a failure, Check should keep returning it", h)
		}
		// Two values taking turns never repeat, but fail the adaptive
		// proportion test once the first comes prop times in a window.
		if prop <= Window/2 {
			tt = NewTester(h)
			if err := tt.Check(bytes.Repeat([]byte{0x55, 0xaa}, Window/2)); !errors.Is(err, ErrHealth) || !strings.Contains(err.Error(), "within 512 bytes") {
				t.Fatalf("h = %v: a source of two values should fail the adaptive proportion test, got %v", h, err)
			}
		}
		// Real randomness passes.
		tt = NewTester(h)
		buf := make([]byte, 1<<20)
		rand.Read(buf)
		if err := tt.Check(buf); err != nil {
			t.Fatalf("h = %v: random bytes failed: %v", h, err)
		}
	}
}

func TestEstimates(t *testing.T) {
	random := make([]byte, 1<<16)
	rand.Read(random)
	counter := make([]byte, 1<<16)
	for i := range counter {
		counter[i] = byte(i % 10)
	}
	halves := make([]byte, 1<<16)
	for i := range halves {
		halves[i] = random[i] & 0x0f // 4 bits of randomness per byte
	}
	cases := []struct {
		name     string
		s        []byte
		mcv, lag [2]float64 // allowed ranges; the lag prediction estimate is the noisier
	}{
		{"random bytes", random, [2]float64{7.3, 8}, [2]float64{5.0, 8}},
		{"one value", bytes.Repeat([]byte{9}, 1<<12), [2]float64{0, 0}, [2]float64{0, 0.01}},
		{"ten values in turn", counter, [2]float64{3.2, 3.33}, [2]float64{0, 0.01}},
		// The lag predictor can do a little worse than chance, so its estimate
		// can come out a little above the true 4 bits.
		{"four random bits", halves, [2]float64{3.8, 4}, [2]float64{2.4, 4.2}},
	}
	for _, c := range cases {
		mcv, lag := MostCommonValue(c.s), LagPrediction(c.s)
		t.Logf("%s: most common value %.3f bits, lag prediction %.3f bits", c.name, mcv, lag)
		if mcv < c.mcv[0] || mcv > c.mcv[1] {
			t.Errorf("%s: most common value estimate %.3f, want %.2f to %.2f", c.name, mcv, c.mcv[0], c.mcv[1])
		}
		if lag < c.lag[0] || lag > c.lag[1] {
			t.Errorf("%s: lag prediction estimate %.3f, want %.2f to %.2f", c.name, lag, c.lag[0], c.lag[1])
		}
		if e := Estimate(c.s); e != min(mcv, lag) {
			t.Errorf("%s: Estimate %.3f, want the smaller of the two", c.name, e)
		}
	}
}
