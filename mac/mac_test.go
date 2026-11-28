// SPDX-License-Identifier: Apache-2.0

package mac

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"
)

var p = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))

// fromLE reads little-endian bytes as a big integer.
func fromLE(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// refSum is a direct, slow implementation of the white paper's definition,
// used to check the fast field arithmetic.
func refSum(msg, key []byte) [TagSize]byte {
	kr := bytes.Clone(key[:16])
	ks := bytes.Clone(key[16:32])
	kr[15] &= 0x7f
	ks[15] &= 0x7f
	r := new(big.Int).Mod(fromLE(kr), p)
	s := new(big.Int).Mod(fromLE(ks), p)

	h := new(big.Int)
	for len(msg) > 0 {
		n := min(len(msg), BlockSize)
		block := append(bytes.Clone(msg[:n]), 1)
		h.Add(h, fromLE(block))
		h.Mul(h, r)
		h.Mod(h, p)
		msg = msg[n:]
	}
	h.Add(h, s)
	h.Mod(h, p)

	be := h.FillBytes(make([]byte, 16))
	var tag [TagSize]byte
	for i := range tag {
		tag[i] = be[15-i]
	}
	return tag
}

func random(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSumMatchesReference(t *testing.T) {
	for n := 0; n <= 100; n++ {
		for range 20 {
			msg, key := random(t, n), random(t, KeySize)
			got, err := Sum(msg, key)
			if err != nil {
				t.Fatal(err)
			}
			if want := refSum(msg, key); got != want {
				t.Fatalf("length %d: got %x, want %x", n, got, want)
			}
		}
	}
	for _, n := range []int{1000, 4096, 65537} {
		msg, key := random(t, n), random(t, KeySize)
		got, _ := Sum(msg, key)
		if want := refSum(msg, key); got != want {
			t.Fatalf("length %d: got %x, want %x", n, got, want)
		}
	}
}

func TestEdgeKeys(t *testing.T) {
	ones := bytes.Repeat([]byte{0xff}, KeySize) // r and s both equal p, so both become 0
	zeros := make([]byte, KeySize)
	almost := bytes.Repeat([]byte{0xff}, KeySize)
	almost[0], almost[16] = 0xfe, 0xfe // r = s = p − 1
	msgs := [][]byte{nil, {0}, bytes.Repeat([]byte{0xff}, 15), bytes.Repeat([]byte{0xff}, 16), random(t, 300)}
	for _, key := range [][]byte{ones, zeros, almost} {
		for _, msg := range msgs {
			got, err := Sum(msg, key)
			if err != nil {
				t.Fatal(err)
			}
			if want := refSum(msg, key); got != want {
				t.Fatalf("key %x, message %x: got %x, want %x", key[:2], msg, got, want)
			}
		}
	}
	if tag, _ := Sum([]byte("anything"), ones); tag != ([TagSize]byte{}) {
		t.Fatalf("with r = s = 0 every tag should be zero, got %x", tag)
	}
}

func TestFieldArithmetic(t *testing.T) {
	pm1 := elem{^uint64(0) - 1, mask63} // p − 1
	cases := [][2]elem{{pm1, pm1}, {pm1, {1, 0}}, {{0, 0}, pm1}, {{1, 0}, {1, 0}}}
	for range 1000 {
		a := load(random(t, 16))
		b := load(random(t, 16))
		cases = append(cases, [2]elem{a, b})
	}
	toBig := func(e elem) *big.Int {
		v := new(big.Int).Lsh(new(big.Int).SetUint64(e.hi), 64)
		return v.Or(v, new(big.Int).SetUint64(e.lo))
	}
	for _, c := range cases {
		a, b := c[0], c[1]
		wantMul := new(big.Int).Mod(new(big.Int).Mul(toBig(a), toBig(b)), p)
		wantAdd := new(big.Int).Mod(new(big.Int).Add(toBig(a), toBig(b)), p)
		if got := toBig(mul(a, b)); got.Cmp(wantMul) != 0 {
			t.Fatalf("mul(%v, %v) = %v, want %v", a, b, got, wantMul)
		}
		if got := toBig(add(a, b)); got.Cmp(wantAdd) != 0 {
			t.Fatalf("add(%v, %v) = %v, want %v", a, b, got, wantAdd)
		}
	}
}

func TestVerify(t *testing.T) {
	msg, key := []byte("Hasta la vista, baby"), random(t, KeySize)
	tag, err := Sum(msg, key)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(msg, key, tag[:]) {
		t.Fatal("valid tag rejected")
	}
	for i := range msg {
		changed := bytes.Clone(msg)
		changed[i] ^= 1
		if Verify(changed, key, tag[:]) {
			t.Fatalf("changed message byte %d accepted", i)
		}
	}
	for i := range tag {
		changed := tag
		changed[i] ^= 1
		if Verify(msg, key, changed[:]) {
			t.Fatalf("changed tag byte %d accepted", i)
		}
	}
	if Verify(msg, key, tag[:15]) {
		t.Fatal("short tag accepted")
	}
	if Verify(append(bytes.Clone(msg), 0), key, tag[:]) {
		t.Fatal("message with an extra zero byte accepted")
	}
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		if _, err := Sum(nil, make([]byte, n)); err != ErrKeySize {
			t.Fatalf("key of %d bytes: got %v, want ErrKeySize", n, err)
		}
	}
}

func FuzzSum(f *testing.F) {
	f.Add([]byte("Hasta la vista, baby"), bytes.Repeat([]byte{7}, KeySize))
	f.Add([]byte{}, make([]byte, KeySize))
	f.Fuzz(func(t *testing.T, msg, key []byte) {
		if len(key) != KeySize {
			if _, err := Sum(msg, key); err != ErrKeySize {
				t.Fatalf("got %v, want ErrKeySize", err)
			}
			return
		}
		got, err := Sum(msg, key)
		if err != nil {
			t.Fatal(err)
		}
		if want := refSum(msg, key); got != want {
			t.Fatalf("got %x, want %x", got, want)
		}
	})
}
