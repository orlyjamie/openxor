// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// slowToeplitz computes T·x straight from the definition, one bit at a time:
// y[i] is the XOR over j of x[j] AND s[i − j + n − 1].
func slowToeplitz(seed, in []byte, n, m int) []byte {
	bit := func(b []byte, i int) byte { return b[i/8] >> (i % 8) & 1 }
	out := make([]byte, m/8)
	for i := range m {
		var acc byte
		for j := range n {
			acc ^= bit(in, j) & bit(seed, i-j+n-1)
		}
		out[i/8] |= acc << (i % 8)
	}
	return out
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func fastToeplitz(t *testing.T, seed, in []byte, n, m int) []byte {
	t.Helper()
	tz, err := newToeplitz(seed, n, m)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, m/8)
	tz.hash(out, in)
	return out
}

// TestToeplitzMatchesSlow compares the fast extractor with the definition,
// for small sizes and for the block sizes openxor uses.
func TestToeplitzMatchesSlow(t *testing.T) {
	sizes := []struct{ n, m, trials int }{
		{64, 64, 20}, {128, 64, 20}, {64, 128, 20}, {256, 192, 10}, {512, 64, 10}, {1024, 1024, 3},
		{8192, 3968, 1}, {16384, 3968, 1}, {32768, 1920, 1},
	}
	for _, sz := range sizes {
		seed := randomBytes(seedBytes(sz.n, sz.m))
		for range sz.trials {
			in := randomBytes(sz.n / 8)
			got, want := fastToeplitz(t, seed, in, sz.n, sz.m), slowToeplitz(seed, in, sz.n, sz.m)
			if !bytes.Equal(got, want) {
				t.Fatalf("%d to %d bits: the extractor gave\n%x\nbut the definition gives\n%x", sz.n, sz.m, got, want)
			}
		}
	}
}

// TestToeplitzProperties checks that the extractor is linear, and that each
// input bit alone gives the seed window its column of T holds.
func TestToeplitzProperties(t *testing.T) {
	const n, m = 256, 128
	seed := randomBytes(seedBytes(n, m))
	x, y := randomBytes(n/8), randomBytes(n/8)
	xy := make([]byte, n/8)
	for i := range xy {
		xy[i] = x[i] ^ y[i]
	}
	hx, hy, hxy := fastToeplitz(t, seed, x, n, m), fastToeplitz(t, seed, y, n, m), fastToeplitz(t, seed, xy, n, m)
	for i := range hxy {
		if hxy[i] != hx[i]^hy[i] {
			t.Fatal("T(x XOR y) isn't T(x) XOR T(y)")
		}
	}
	if !bytes.Equal(fastToeplitz(t, seed, make([]byte, n/8), n, m), make([]byte, m/8)) {
		t.Fatal("T(0) isn't 0")
	}
	bit := func(b []byte, i int) byte { return b[i/8] >> (i % 8) & 1 }
	for _, j := range []int{0, 1, 63, 64, 100, n - 1} {
		in := make([]byte, n/8)
		in[j/8] = 1 << (j % 8)
		out := fastToeplitz(t, seed, in, n, m)
		for i := range m {
			if bit(out, i) != bit(seed, i-j+n-1) {
				t.Fatalf("input bit %d alone: output bit %d isn't seed bit %d", j, i, i-j+n-1)
			}
		}
	}
	// The seed's last byte has one bit no output depends on, as seedBytes says.
	changed := bytes.Clone(seed)
	changed[len(changed)-1] ^= 0x80
	for range 5 {
		in := randomBytes(n / 8)
		if !bytes.Equal(fastToeplitz(t, seed, in, n, m), fastToeplitz(t, changed, in, n, m)) {
			t.Fatal("the seed's last bit changed the output")
		}
	}
	if _, err := newToeplitz(seed, 100, 64); err == nil {
		t.Error("sizes that aren't multiples of 64 should be refused")
	}
	if _, err := newToeplitz(seed[1:], n, m); err == nil {
		t.Error("a seed of the wrong length should be refused")
	}
}

// TestBlockSizes checks each source's block against the leftover hash lemma:
// the output is at least 128 bits shorter than the min-entropy credited, so
// each block is within 2^−64 of uniform.
func TestBlockSizes(t *testing.T) {
	sources := []*Source{timingJitter(), Device("test"), FromReader("test", "", bytes.NewReader(nil), 4)}
	if s := instruction(); s != nil {
		sources = append(sources, s)
	}
	for _, s := range sources {
		k := int(float64(s.rawBlock) * s.Assumed)
		if s.n != 8*s.rawBlock || s.m <= 0 || s.m%64 != 0 || k-s.m < 2*securityBits || k-s.m >= 2*securityBits+64 {
			t.Errorf("%s: %d raw bytes at %g bits each give %d to %d bits", s.Name, s.rawBlock, s.Assumed, s.n, s.m)
		}
		t.Logf("%s: blocks of %d raw bytes (%d bits) at %g bits each, %d bits of min-entropy, extracted to %d bits (%d bytes); statistical distance at most 2^-%d per block",
			s.Name, s.rawBlock, s.n, s.Assumed, k, s.m, s.m/8, (k-s.m)/2)
	}
	for name, want := range map[string][2]int{"jitter": {32768, 1920}, "instruction": {8192, 3968}, "device": {16384, 3968}} {
		var n, m int
		switch name {
		case "jitter":
			n, m = blockBits(jitterBlock, jitterRate)
		case "instruction":
			n, m = blockBits(1024, instructionRate)
		case "device":
			n, m = blockBits(2048, deviceRate)
		}
		if n != want[0] || m != want[1] {
			t.Errorf("%s: blocks are %d to %d bits, want %d to %d", name, n, m, want[0], want[1])
		}
	}
}

// The known-answer file, testdata/toeplitz.json. scripts/check_extractor.py
// checks the same file with a second implementation, in Python.
type katFile struct {
	About   string     `json:"about"`
	Expand  string     `json:"expand"`
	Blocks  []katBlock `json:"blocks"`
	Vectors []kat      `json:"vectors"`
}

type katBlock struct {
	Source      string  `json:"source"`
	RawBytes    int     `json:"raw_bytes"`
	BitsPerByte float64 `json:"bits_per_byte"`
	InputBits   int     `json:"input_bits"`
	OutputBits  int     `json:"output_bits"`
}

type kat struct {
	Name       string `json:"name"`
	InputBits  int    `json:"input_bits"`
	OutputBits int    `json:"output_bits"`
	Seed       string `json:"seed,omitempty"`
	SeedLabel  string `json:"seed_label,omitempty"`
	Input      string `json:"input,omitempty"`
	InputLabel string `json:"input_label,omitempty"`
	Output     string `json:"output"`
}

// expand returns n bytes of SHA-256(label || i as 8 bytes, little-endian),
// for i = 0, 1, 2 and so on, joined.
func expand(label string, n int) []byte {
	var out []byte
	for i := uint64(0); len(out) < n; i++ {
		h := sha256.Sum256(binary.LittleEndian.AppendUint64([]byte(label), i))
		out = append(out, h[:]...)
	}
	return out[:n]
}

func katBytes(t *testing.T, hexText, label string, n int) []byte {
	t.Helper()
	if label != "" {
		return expand(label, n)
	}
	b, err := hex.DecodeString(hexText)
	if err != nil || len(b) != n {
		t.Fatalf("bad hex %q for %d bytes", hexText, n)
	}
	return b
}

func TestKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/toeplitz.json")
	if err != nil {
		t.Fatal(err)
	}
	var f katFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 10 || len(f.Blocks) != 3 {
		t.Fatalf("testdata/toeplitz.json has %d vectors and %d blocks", len(f.Vectors), len(f.Blocks))
	}
	rates := map[string]float64{"timing jitter": jitterRate, "processor noise instruction": instructionRate, "USB generator": deviceRate}
	for _, b := range f.Blocks {
		n, m := blockBits(b.RawBytes, b.BitsPerByte)
		if rates[b.Source] != b.BitsPerByte || n != b.InputBits || m != b.OutputBits {
			t.Errorf("block for %s: the file says %d raw bytes at %g bits give %d to %d bits; openxor uses %g bits and gets %d to %d",
				b.Source, b.RawBytes, b.BitsPerByte, b.InputBits, b.OutputBits, rates[b.Source], n, m)
		}
	}
	for _, v := range f.Vectors {
		n, m := v.InputBits, v.OutputBits
		seed := katBytes(t, v.Seed, v.SeedLabel, seedBytes(n, m))
		in := katBytes(t, v.Input, v.InputLabel, n/8)
		want := slowToeplitz(seed, in, n, m)
		if got := fastToeplitz(t, seed, in, n, m); !bytes.Equal(got, want) {
			t.Errorf("%s: the extractor and the definition disagree", v.Name)
		}
		if got := hex.EncodeToString(want); got != v.Output {
			t.Errorf("%s: output %s, but testdata/toeplitz.json says %q", v.Name, got, v.Output)
		}
	}
}

func BenchmarkToeplitz(b *testing.B) {
	for name, sz := range map[string][2]int{"jitter": {32768, 1920}, "instruction": {8192, 3968}, "device": {16384, 3968}} {
		b.Run(name, func(b *testing.B) {
			n, m := sz[0], sz[1]
			tz, err := newToeplitz(randomBytes(seedBytes(n, m)), n, m)
			if err != nil {
				b.Fatal(err)
			}
			in, out := randomBytes(n/8), make([]byte, m/8)
			b.SetBytes(int64(m / 8))
			for b.Loop() {
				tz.hash(out, in)
			}
		})
	}
}
