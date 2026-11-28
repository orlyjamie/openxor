// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// std is the operating system's randomness, for both the set ID and the
// coefficients.
var std = Randomness{Set: rand.Reader, Coefficients: rand.Reader}

func random(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// slowMul multiplies in GF(2^8) the textbook way: multiply as polynomials with
// coefficients 0 and 1, then reduce modulo x^8 + x^4 + x^3 + x + 1.
func slowMul(a, b byte) byte {
	var p uint16
	for i := 0; i < 8; i++ {
		if b&(1<<i) != 0 {
			p ^= uint16(a) << i
		}
	}
	for i := 15; i >= 8; i-- {
		if p&(1<<i) != 0 {
			p ^= 0x11b << (i - 8)
		}
	}
	return byte(p)
}

func TestMulMatchesReference(t *testing.T) {
	for a := range 256 {
		for b := range 256 {
			if got, want := mul(byte(a), byte(b)), slowMul(byte(a), byte(b)); got != want {
				t.Fatalf("mul(%#x, %#x) = %#x, want %#x", a, b, got, want)
			}
		}
	}
}

func TestInverse(t *testing.T) {
	if inv(0) != 0 {
		t.Fatalf("inv(0) = %#x, want 0", inv(0))
	}
	for a := 1; a < 256; a++ {
		// The slow way: try every b.
		want := 0
		for b := 1; b < 256; b++ {
			if slowMul(byte(a), byte(b)) == 1 {
				want = b
			}
		}
		if got := inv(byte(a)); int(got) != want {
			t.Fatalf("inv(%#x) = %#x, want %#x", a, got, want)
		}
	}
}

func TestMulAdd(t *testing.T) {
	for _, n := range []int{0, 1, 7, 8, 9, 15, 16, 17, 33, 1000} {
		src := random(t, n)
		dst := random(t, n)
		for c := range 256 {
			got := bytes.Clone(dst)
			mulAdd(got, src, byte(c))
			for i := range src {
				if want := dst[i] ^ slowMul(byte(c), src[i]); got[i] != want {
					t.Fatalf("length %d, c = %#x, byte %d: got %#x, want %#x", n, c, i, got[i], want)
				}
			}
		}
	}
}

// subsets calls f with every subset of size k of the positions 0 to n − 1.
func subsets(n, k int, f func([]int)) {
	c := make([]int, k)
	for i := range c {
		c[i] = i
	}
	for {
		f(c)
		if !nextCombination(c, n) {
			return
		}
	}
}

func TestEveryRequiredSubsetRebuilds(t *testing.T) {
	// 70,000 bytes crosses the 64 KiB chunk boundary in Split.
	for _, size := range []int{0, 1, 31, 70000} {
		secret := random(t, size)
		for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 3}, {3, 5}, {4, 7}, {5, 5}} {
			k, n := kn[0], kn[1]
			shares, err := Split(secret, k, n, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			for m := k; m <= n; m++ {
				subsets(n, m, func(c []int) {
					xs := make([]byte, m)
					ys := make([][]byte, m)
					for j, i := range c {
						xs[j] = byte(i + 1)
						ys[j] = shares[i]
					}
					got, err := Combine(xs, ys)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, secret) {
						t.Fatalf("%d of %d, size %d: shares %v did not rebuild the secret", k, n, size, c)
					}
				})
			}
		}
	}
}

// fixed is a source of "randomness" that returns the bytes it was given.
type fixed struct{ b []byte }

func (f *fixed) Read(p []byte) (int, error) {
	n := copy(p, f.b)
	f.b = f.b[n:]
	return n, nil
}

// TestFewerRevealNothing checks the threshold property exhaustively for small
// cases: over every choice of random coefficients, any k − 1 shares of a
// one-byte secret take every possible value exactly once, whatever the secret.
// So seeing them tells you nothing about the secret.
func TestFewerRevealNothing(t *testing.T) {
	for _, secret := range []byte{0x00, 0x01, 0x5a, 0xff} {
		// 2 of 3: one share alone, over all 256 coefficients.
		var one [3][256]int
		for a := range 256 {
			shares, err := Split([]byte{secret}, 2, 3, &fixed{[]byte{byte(a)}})
			if err != nil {
				t.Fatal(err)
			}
			for i, s := range shares {
				one[i][s[0]]++
			}
		}
		for i := range one {
			for v, count := range one[i] {
				if count != 1 {
					t.Fatalf("2 of 3, secret %#x: share %d took the value %#x %d times", secret, i+1, v, count)
				}
			}
		}

		// 3 of 4: every pair of shares, over all 65,536 pairs of coefficients.
		pairs := make(map[[2]int][]int)
		subsets(4, 2, func(c []int) { pairs[[2]int{c[0], c[1]}] = make([]int, 1<<16) })
		for a := range 1 << 16 {
			shares, err := Split([]byte{secret}, 3, 4, &fixed{[]byte{byte(a), byte(a >> 8)}})
			if err != nil {
				t.Fatal(err)
			}
			for p, counts := range pairs {
				counts[int(shares[p[0]][0])<<8|int(shares[p[1]][0])]++
			}
		}
		for p, counts := range pairs {
			for v, count := range counts {
				if count != 1 {
					t.Fatalf("3 of 4, secret %#x: shares %d and %d took the values %#04x %d times", secret, p[0]+1, p[1]+1, v, count)
				}
			}
		}
	}
}

func TestSettings(t *testing.T) {
	for _, kn := range [][2]int{{1, 1}, {1, 2}, {0, 2}, {3, 2}, {2, 256}, {-1, 5}, {0, 0}} {
		if _, err := Split([]byte("x"), kn[0], kn[1], rand.Reader); !errors.Is(err, ErrSettings) {
			t.Errorf("Split with %d of %d: got %v, want ErrSettings", kn[0], kn[1], err)
		}
		if _, err := Scramble(Secret{Kind: Text, Content: []byte("x")}, kn[0], kn[1], std); !errors.Is(err, ErrSettings) {
			t.Errorf("Scramble with %d of %d: got %v, want ErrSettings", kn[0], kn[1], err)
		}
	}
	if _, err := Split([]byte("x"), 255, 255, rand.Reader); err != nil {
		t.Fatalf("255 of 255: %v", err)
	}
	for _, bad := range [][]byte{nil, {0, 1}, {1, 1}} {
		ys := make([][]byte, len(bad))
		for i := range ys {
			ys[i] = []byte{1}
		}
		if _, err := Combine(bad, ys); !errors.Is(err, ErrShares) {
			t.Errorf("Combine with x values %v: got %v, want ErrShares", bad, err)
		}
	}
	if _, err := Combine([]byte{1, 2}, [][]byte{{1}, {1, 2}}); !errors.Is(err, ErrShares) {
		t.Errorf("Combine with shares of different lengths: got %v", err)
	}
}

func scramble(t *testing.T, s Secret, k, n int) []Shard {
	t.Helper()
	shards, err := Scramble(s, k, n, std)
	if err != nil {
		t.Fatal(err)
	}
	return shards
}

// roundTrip writes every shard to bytes and reads it back.
func roundTrip(t *testing.T, shards []Shard) []Shard {
	t.Helper()
	out := make([]Shard, len(shards))
	for i, s := range shards {
		b, err := s.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if out[i], err = Parse(b); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestScrambleRoundTrip(t *testing.T) {
	secrets := []Secret{
		{Kind: Text, Content: []byte("correct horse battery staple")},
		{Kind: Text, Content: nil},
		{Kind: File, Name: "taxes.pdf", Content: random(t, 70000)},
		{Kind: File, Name: "empty.txt", Content: nil},
		{Kind: File, Name: "résumé – final.docx", Content: []byte("hello")},
		{Kind: Folder, Name: "Documents", Content: random(t, 5000)},
	}
	for _, s := range secrets {
		for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}} {
			k, n := kn[0], kn[1]
			shards := roundTrip(t, scramble(t, s, k, n))
			for i, sh := range shards {
				if sh.Required != k || sh.Total != n || sh.Number != i+1 || sh.Set != shards[0].Set {
					t.Fatalf("shard %d has header %d of %d, number %d", i, sh.Required, sh.Total, sh.Number)
				}
			}
			subsets(n, k, func(c []int) {
				var some []Shard
				for _, i := range c {
					some = append(some, shards[i])
				}
				got, bad, err := Unscramble(some)
				if err != nil {
					t.Fatalf("%q, %d of %d, shards %v: %v", s.Name, k, n, c, err)
				}
				if got.Kind != s.Kind || got.Name != s.Name || !bytes.Equal(got.Content, s.Content) || len(bad) != 0 {
					t.Fatalf("%q, %d of %d: round trip changed the secret", s.Name, k, n)
				}
			})
			// All the shards together, in reverse order, also work.
			var all []Shard
			for i := n - 1; i >= 0; i-- {
				all = append(all, shards[i])
			}
			if got, bad, err := Unscramble(all); err != nil || !bytes.Equal(got.Content, s.Content) || len(bad) != 0 {
				t.Fatalf("all %d shards: %v, %v", n, err, bad)
			}
		}
	}
}

func TestFreshRandomnessEveryTime(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("same secret")}
	a := scramble(t, s, 2, 2)
	b := scramble(t, s, 2, 2)
	if a[0].Set == b[0].Set || bytes.Equal(a[0].Data, b[0].Data) || bytes.Equal(a[1].Data, b[1].Data) {
		t.Fatal("scrambling the same secret twice reused randomness")
	}
}

func TestLengthIsHidden(t *testing.T) {
	size := func(s Secret) int {
		t.Helper()
		return len(scramble(t, s, 2, 2)[0].Data)
	}
	// Short secrets all give shards of the same size, whatever their kind or name.
	short := []Secret{
		{Kind: Text, Content: []byte("a")},
		{Kind: Text, Content: []byte(strings.Repeat("word ", 24))},
		{Kind: File, Name: "key.pem", Content: random(t, 3000)},
		{Kind: Folder, Name: "a much longer folder name than usual", Content: random(t, 4000)},
	}
	for _, s := range short {
		if got := size(s); got != MinLength {
			t.Fatalf("%d bytes gave shards of %d bytes, want %d", len(s.Content), got, MinLength)
		}
	}
	// Longer files are rounded, so nearby sizes look the same.
	if a, b := size(Secret{Kind: File, Name: "a", Content: make([]byte, 100000)}), size(Secret{Kind: File, Name: "a", Content: make([]byte, 100001)}); a != b {
		t.Fatalf("100,000 and 100,001 bytes gave shards of %d and %d bytes", a, b)
	}
	// Rounding never adds more than about 12%.
	for _, n := range []int{5000, 65536, 1_000_000, 123_456_789} {
		got := blockLen(fixedLen + n)
		if got < fixedLen+n || got%16 != 0 || float64(got) > float64(fixedLen+n)*1.13+16 {
			t.Fatalf("%d bytes rounded to %d", n, got)
		}
	}
}

func TestEveryDamageIsDetected(t *testing.T) {
	shards := scramble(t, Secret{Kind: Text, Content: []byte("hello")}, 2, 2)
	b, err := shards[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		for _, bit := range []byte{1, 0x80} {
			changed := bytes.Clone(b)
			changed[i] ^= bit
			_, err := Parse(changed)
			if !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNotShard) && !errors.Is(err, ErrVersion) {
				t.Fatalf("change to byte %d (bit %#x) was not detected: %v", i, bit, err)
			}
		}
	}
	for _, cut := range [][]byte{b[:len(b)-1], b[:HeaderSize], b[:5], append(bytes.Clone(b), 0)} {
		if _, err := Parse(cut); !errors.Is(err, ErrDamaged) {
			t.Fatalf("shard of %d bytes instead of %d: got %v, want ErrDamaged", len(cut), len(b), err)
		}
	}
	for _, other := range [][]byte{nil, []byte("hello"), []byte("OXS"), []byte("oxs1 and more")} {
		if _, err := Parse(other); !errors.Is(err, ErrNotShard) {
			t.Fatalf("Parse(%q): got %v, want ErrNotShard", other, err)
		}
	}
	for _, version := range []int{1, Version + 1} {
		other := bytes.Clone(b)
		other[4] = byte(version)
		_, err := Parse(other)
		var v *VersionError
		if !errors.Is(err, ErrVersion) || !errors.As(err, &v) || v.Version != version {
			t.Fatalf("version %d: got %v, want a VersionError for version %d", version, err, version)
		}
	}
}

// reseal recomputes a shard file's checksum after a deliberate change.
func reseal(b []byte) {
	end := len(b) - SumSize
	sum := sha256.Sum256(b[:end])
	copy(b[end:], sum[:])
}

func TestImpossibleHeadersAreDamaged(t *testing.T) {
	shards := scramble(t, Secret{Kind: Text, Content: []byte("hello")}, 2, 3)
	b, err := shards[2].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Byte 5 is the flags, then k, n and the shard's number.
	for _, change := range []struct {
		at  int
		val byte
	}{{5, 2}, {5, 0x81}, {6, 1}, {6, 4}, {7, 1}, {8, 0}, {8, 4}} {
		bad := bytes.Clone(b)
		bad[change.at] = change.val
		reseal(bad)
		if _, err := Parse(bad); !errors.Is(err, ErrDamaged) {
			t.Fatalf("byte %d set to %d: got %v, want ErrDamaged", change.at, change.val, err)
		}
	}
}

func TestMixedSets(t *testing.T) {
	a := scramble(t, Secret{Kind: Text, Content: []byte("one")}, 2, 3)
	b := scramble(t, Secret{Kind: Text, Content: []byte("two")}, 2, 3)
	_, _, err := Unscramble([]Shard{a[0], a[1], b[2]})
	var mixed *MixedError
	if !errors.As(err, &mixed) || mixed.First != 0 || mixed.Other != 2 {
		t.Fatalf("got %v, want a MixedError for positions 0 and 2", err)
	}
}

func TestTooFew(t *testing.T) {
	shards := scramble(t, Secret{Kind: File, Name: "taxes.pdf", Content: []byte("1040")}, 3, 5)
	// The same shard given twice counts once.
	_, _, err := Unscramble([]Shard{shards[4], shards[1], shards[4]})
	var few *TooFewError
	if !errors.As(err, &few) || few.Required != 3 || few.Total != 5 || few.Given != 2 {
		t.Fatalf("got %v (%+v), want a TooFewError: 3 of 5 needed, 2 given", err, few)
	}
	if _, _, err := Unscramble(nil); !errors.As(err, &few) {
		t.Fatalf("no shards: got %v", err)
	}
}

func TestConflicts(t *testing.T) {
	shards := scramble(t, Secret{Kind: Text, Content: []byte("hello")}, 2, 3)
	changed := shards[1]
	changed.Data = bytes.Clone(changed.Data)
	changed.Data[0] ^= 1
	var conflict *ConflictError
	if _, _, err := Unscramble([]Shard{shards[0], shards[1], changed}); !errors.As(err, &conflict) || conflict.First != 1 || conflict.Other != 2 {
		t.Fatalf("two different shards 2: got %v", err)
	}
	other := shards[1]
	other.Total = 4
	if _, _, err := Unscramble([]Shard{shards[0], other}); !errors.As(err, &conflict) {
		t.Fatalf("shards that disagree about the total: got %v", err)
	}
	wrong := shards[1]
	wrong.Number = 9
	if _, _, err := Unscramble([]Shard{shards[0], wrong}); !errors.Is(err, ErrSettings) {
		t.Fatalf("shard number above the total: got %v", err)
	}
}

func TestAlteredShards(t *testing.T) {
	s := Secret{Kind: File, Name: "will.pdf", Content: random(t, 9000)}
	shards := scramble(t, s, 2, 3)
	altered := shards[1]
	altered.Data = bytes.Clone(altered.Data)
	altered.Data[100] ^= 0x40

	// With only the required number, a changed shard is caught by the fingerprint.
	if _, _, err := Unscramble([]Shard{shards[0], altered}); !errors.Is(err, ErrMismatch) {
		t.Fatalf("2 shards, one changed: got %v, want ErrMismatch", err)
	}
	// With a spare, the secret is rebuilt without it, and the changed one is named.
	for _, given := range [][]Shard{{shards[0], altered, shards[2]}, {altered, shards[0], shards[2]}, {shards[0], shards[2], altered}} {
		got, bad, err := Unscramble(given)
		if err != nil || !bytes.Equal(got.Content, s.Content) {
			t.Fatalf("3 shards, one changed: %v", err)
		}
		if len(bad) != 1 || given[bad[0]].Number != 2 {
			t.Fatalf("the changed shard was not named: %v", bad)
		}
	}
}

func TestChecks(t *testing.T) {
	cases := []struct {
		k, n, want int
		every      bool
	}{
		{2, 2, 1, true},
		{2, 3, 3, true},
		{3, 5, 10, true},
		{4, 13, 715, true},
		{2, 45, 990, true},
		{4, 14, 1, false},
		{2, 46, 1, false},
		{128, 255, 1, false},
	}
	for _, c := range cases {
		got, every := Checks(c.k, c.n)
		if got != c.want || every != c.every {
			t.Errorf("Checks(%d, %d) = %d, %v; want %d, %v", c.k, c.n, got, every, c.want, c.every)
		}
		if !every {
			if sets := checkSets(c.k, c.n); len(sets) != 1 || sets[0][0] != 0 || sets[0][c.k-1] != c.k-1 {
				t.Fatalf("%d of %d: rebuilds from %v, want shards 1 to %d", c.k, c.n, sets, c.k)
			}
			continue
		}
		used := make([]bool, c.n)
		seen := map[string]bool{}
		for _, set := range checkSets(c.k, c.n) {
			if len(set) != c.k {
				t.Fatalf("%d of %d: a combination of %d shards", c.k, c.n, len(set))
			}
			inSet := map[int]bool{}
			for _, i := range set {
				if i < 0 || i >= c.n || inSet[i] {
					t.Fatalf("%d of %d: bad combination %v", c.k, c.n, set)
				}
				inSet[i] = true
				used[i] = true
			}
			key := fmt.Sprint(set)
			if seen[key] {
				t.Fatalf("%d of %d: combination %v checked twice", c.k, c.n, set)
			}
			seen[key] = true
		}
		for i, u := range used {
			if !u {
				t.Fatalf("%d of %d: shard %d is never checked", c.k, c.n, i+1)
			}
		}
	}
	if n, _ := Checks(1, 2); n != 0 {
		t.Fatal("Checks accepted 1 of 2")
	}
}

func TestVerifyCatchesDamage(t *testing.T) {
	s := Secret{Kind: File, Name: "a", Content: random(t, 10000)}
	plain, err := encode(s)
	if err != nil {
		t.Fatal(err)
	}
	// 3 of 5 rebuilds from all 10 combinations; 2 of 50 and 3 of 20 have more
	// than 1,000, so they rebuild from the first shards and check the others
	// against them.
	for _, kn := range [][2]int{{3, 5}, {2, 50}, {3, 20}} {
		k, n := kn[0], kn[1]
		shards := scramble(t, s, k, n)
		if err := verify(shards, plain); err != nil {
			t.Fatal(err)
		}
		for i := range shards {
			at := (i * 997) % len(plain)
			shards[i].Data[at] ^= 1
			if err := verify(shards, plain); !errors.Is(err, ErrCheck) {
				t.Fatalf("%d of %d, damage to shard %d: got %v, want ErrCheck", k, n, i+1, err)
			}
			shards[i].Data[at] ^= 1
		}
	}
}

// TestCheckCoversEveryCombination shows that when Scramble's check passes for
// more than 1,000 combinations, every combination really does rebuild the
// secret, by trying them all for 3 of 20 (1,140 combinations).
func TestCheckCoversEveryCombination(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	shards := scramble(t, s, 3, 20)
	if _, every := Checks(3, 20); every {
		t.Fatal("3 of 20 should have more than 1,000 combinations")
	}
	tried := 0
	subsets(20, 3, func(c []int) {
		got, bad, err := Unscramble([]Shard{shards[c[0]], shards[c[1]], shards[c[2]]})
		if err != nil || !bytes.Equal(got.Content, s.Content) || len(bad) != 0 {
			t.Fatalf("shards %v: %v", c, err)
		}
		tried++
	})
	if tried != 1140 {
		t.Fatalf("tried %d combinations, want 1,140", tried)
	}
}

func TestNames(t *testing.T) {
	for _, name := range []string{"taxes.pdf", "résumé – final.docx", "...", "a b", strings.Repeat("n", 255)} {
		if !ValidName(name) {
			t.Errorf("ValidName(%q) = false", name)
		}
	}
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "bad\x00name", "tab\tname", strings.Repeat("n", 256), "\xff"} {
		if ValidName(name) {
			t.Errorf("ValidName(%q) = true", name)
		}
		if _, err := Scramble(Secret{Kind: File, Name: name, Content: []byte("x")}, 2, 2, std); !errors.Is(err, ErrName) {
			t.Errorf("Scramble with name %q: got %v, want ErrName", name, err)
		}
	}
	if _, err := Scramble(Secret{Kind: Text, Name: "text has no name"}, 2, 2, std); !errors.Is(err, ErrName) {
		t.Errorf("text with a name: got %v, want ErrName", err)
	}
	if _, err := Scramble(Secret{Kind: 9, Name: "x"}, 2, 2, std); !errors.Is(err, ErrKind) {
		t.Errorf("unknown kind: got %v, want ErrKind", err)
	}
}

func TestDecodeRefusesOddBlocks(t *testing.T) {
	good, err := encode(Secret{Kind: File, Name: "a.txt", Content: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decode(good); err != nil {
		t.Fatal(err)
	}
	type change struct {
		what string
		do   func(b []byte)
	}
	for _, c := range []change{
		{"unknown kind", func(b []byte) { b[0] = 7 }},
		{"text with a name", func(b []byte) { b[0] = byte(Text) }},
		{"name longer than the block allows", func(b []byte) { b[1] = 255 }},
		{"content longer than the block", func(b []byte) { b[9] = 0x10 }},
		{"stray byte after the content", func(b []byte) { b[len(b)-SumSize-1] = 1 }},
		{"unsafe name", func(b []byte) { b[2] = '/' }},
	} {
		b := bytes.Clone(good)
		c.do(b)
		reseal(b)
		if _, err := decode(b); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", c.what, err)
		}
	}
	b := bytes.Clone(good)
	b[20] ^= 1
	if _, err := decode(b); !errors.Is(err, ErrMismatch) {
		t.Errorf("changed without fixing the fingerprint: got %v, want ErrMismatch", err)
	}
}

func FuzzParse(f *testing.F) {
	// Small seeds: the fuzzer's minimizer takes time that grows with the square
	// of an input's size, and real shards are at least 4 KB.
	for _, s := range []Shard{
		{Required: 2, Total: 3, Number: 1, Data: []byte("abcd")},
		{Required: 255, Total: 255, Number: 255, Hardware: true},
	} {
		b, err := s.MarshalBinary()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("OXS1"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b)
		if err != nil {
			return
		}
		// Anything Parse accepts is exactly what MarshalBinary writes for it.
		again, err := s.MarshalBinary()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("Parse accepted a shard that MarshalBinary does not write back the same: %v", err)
		}
	})
}

func FuzzDecode(f *testing.F) {
	// Blocks without the zero bytes that pad real ones to at least 4 KB, which
	// decode accepts too.
	f.Add([]byte{byte(Text), 0, 4, 0, 0, 0, 0, 0, 0, 0, 'f', 'u', 'z', 'z'})
	f.Add([]byte{byte(File), 1, 'a', 1, 0, 0, 0, 0, 0, 0, 0, 'b', 0, 0})
	f.Add([]byte{byte(Folder), 2, 'd', 'r', 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		// Give every input a matching fingerprint, so decode looks past it.
		sum := sha256.Sum256(body)
		s, err := decode(append(bytes.Clone(body), sum[:]...))
		if err != nil {
			return
		}
		b, err := encode(s)
		if err != nil {
			t.Fatalf("decode returned a secret encode refuses: %v", err)
		}
		again, err := decode(b)
		if err != nil || again.Kind != s.Kind || again.Name != s.Name || !bytes.Equal(again.Content, s.Content) {
			t.Fatalf("decoded secret does not round trip: %v", err)
		}
	})
}
