// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"openxor.com/mac"
)

// The tests in this file check what shard format 3 must guarantee (white
// paper sections 4.4 and 10). Many of them play an attacker who holds some
// shard files, may know what was scrambled, and writes whatever files they
// like. An anchor is a file given exactly as Scramble wrote it, whose last 80
// bytes the attacker never used. When an anchor is given, Unscramble must
// never give back anything but what was scrambled, and it must never name a
// file given exactly as Scramble wrote it.

// newRand returns a source of random choices for a test, and logs its seed so
// that a failure can be repeated.
func newRand(t *testing.T) *mrand.Rand {
	t.Helper()
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	return mrand.New(mrand.NewPCG(seed, seed>>32))
}

// filesOf writes every shard as a shard file.
func filesOf(t *testing.T, shards []Shard) [][]byte {
	t.Helper()
	files := make([][]byte, len(shards))
	for i, sh := range shards {
		b, err := sh.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		files[i] = b
	}
	return files
}

// scrambleFiles scrambles s into n shard files, any k of which rebuild it.
func scrambleFiles(t *testing.T, s Secret, k, n int) [][]byte {
	t.Helper()
	return filesOf(t, scramble(t, s, k, n))
}

// pick returns the files with the given shard numbers, in that order.
func pick(files [][]byte, numbers ...int) [][]byte {
	out := make([][]byte, len(numbers))
	for i, j := range numbers {
		out[i] = files[j-1]
	}
	return out
}

// lengthOf returns L, the length of the shard bytes in a shard file.
func lengthOf(f []byte) int {
	return len(f) - Overhead
}

// dataOf returns a shard file's shard bytes, in place.
func dataOf(f []byte) []byte {
	return f[HeaderSize : HeaderSize+lengthOf(f)]
}

// ownOf returns a shard file's own key, in place.
func ownOf(f []byte) []byte {
	at := HeaderSize + lengthOf(f)
	return f[at : at+PadSize]
}

// tauOf returns a shard file's own check, in place.
func tauOf(f []byte) []byte {
	at := HeaderSize + lengthOf(f) + PadSize
	return f[at : at+mac.TagSize]
}

// sigmaOf returns a shard file's naming check, in place.
func sigmaOf(f []byte) []byte {
	at := HeaderSize + lengthOf(f) + PadSize + mac.TagSize
	return f[at : at+mac.TagSize]
}

// rebuildOf rebuilds the block from shard files with different numbers,
// without checking anything.
func rebuildOf(files ...[]byte) []byte {
	xs := make([]byte, len(files))
	ys := make([][]byte, len(files))
	for i, f := range files {
		xs[i] = f[8]
		ys[i] = dataOf(f)
	}
	b := make([]byte, len(ys[0]))
	interpolate(b, xs, ys, 0)
	return b
}

// fieldP is the prime of the one-time MAC, 2^127 − 1.
var fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))

// leInt reads little-endian bytes as a number.
func leInt(b []byte) *big.Int {
	be := slices.Clone(b)
	slices.Reverse(be)
	return new(big.Int).SetBytes(be)
}

// le16 writes x, which must be below 2^128, as 16 little-endian bytes.
func le16(x *big.Int) []byte {
	b := x.FillBytes(make([]byte, 16))
	slices.Reverse(b)
	return b
}

// hashPart returns the one-time MAC's hash of msg under the 16-byte r, before
// the pad is added: the MAC of msg under r followed by a pad of 0.
func hashPart(t *testing.T, msg, r []byte) *big.Int {
	t.Helper()
	tag, err := mac.Sum(msg, append(bytes.Clone(r), make([]byte, PadSize)...))
	if err != nil {
		t.Fatal(err)
	}
	return leInt(tag[:])
}

// setPadToConfirm sets the check pad for file's number in block, a block of n
// shards, so that file confirms block: to τ − h(H ‖ M, r), from the file's own
// header, own key and own check. Whoever holds a file knows those, and whoever
// makes up a block chooses its pads, so they can make their own files confirm
// any block they make up.
func setPadToConfirm(t *testing.T, block []byte, n int, file []byte) {
	t.Helper()
	padsAt := len(block) - PadSize*n
	msg := append(bytes.Clone(file[:HeaderSize]), block[:padsAt]...)
	s := new(big.Int).Sub(leInt(tauOf(file)), hashPart(t, msg, ownOf(file)))
	s.Mod(s, fieldP)
	at := padsAt + PadSize*(int(file[8])-1)
	copy(block[at:at+PadSize], le16(s))
}

// sealToConfirm gives file, whose header and shard bytes are already written,
// the own key r, and the own check, naming check and checksum that make it
// confirm block, a block of n shards, and pass its naming check there: as
// whoever made up both the file and the block could.
func sealToConfirm(t *testing.T, file, block []byte, n int, r []byte) {
	t.Helper()
	length := len(block)
	padsAt, keysAt := length-PadSize*n, length-perShard*n
	j := int(file[8]) - 1
	own := ownOf(file)
	copy(own, r)
	own[PadSize-1] &= 0x7f
	key := append(bytes.Clone(own), block[padsAt+PadSize*j:padsAt+PadSize*(j+1)]...)
	tau, err := mac.Sum(append(bytes.Clone(file[:HeaderSize]), block[:padsAt]...), key)
	if err != nil {
		t.Fatal(err)
	}
	copy(tauOf(file), tau[:])
	sigma, err := mac.Sum(file[:HeaderSize+length+PadSize+mac.TagSize], block[keysAt+KeySize*j:keysAt+KeySize*(j+1)])
	if err != nil {
		t.Fatal(err)
	}
	copy(sigmaOf(file), sigma[:])
	reseal(file)
}

// madeUp returns a shard file under number that the attacker made up. It has
// like's header, but for the number, the shard bytes that make it rebuild
// block together with the files others, and checks that confirm block.
func madeUp(t *testing.T, like []byte, number int, others [][]byte, block []byte, n int) []byte {
	t.Helper()
	f := make([]byte, Overhead+len(block))
	copy(f, like[:HeaderSize])
	f[8] = byte(number)
	xs := []byte{0}
	ys := [][]byte{block}
	for _, o := range others {
		xs = append(xs, o[8])
		ys = append(ys, dataOf(o))
	}
	interpolate(dataOf(f), xs, ys, byte(number))
	sealToConfirm(t, f, block, n, random(t, PadSize))
	if !bytes.Equal(rebuildOf(append([][]byte{f}, others...)...), block) {
		t.Fatal("the made-up shard doesn't rebuild the made-up block")
	}
	return f
}

// madeUpBlock returns a block laid out for s in n shards, of the given length,
// with random naming keys and check pads.
func madeUpBlock(t *testing.T, s Secret, n, length int) []byte {
	t.Helper()
	b, err := encode(s, n)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != length {
		t.Fatalf("the made-up block is %d bytes, not %d", len(b), length)
	}
	copy(b[length-perShard*n:], random(t, perShard*n))
	return b
}

// other is what the attackers want rebuilt instead of what was scrambled.
var other = Secret{Kind: Text, Content: []byte("not what was scrambled")}

// isSubset reports whether every position in a is in b.
func isSubset(a, b []int) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// expectRefused fails the test unless Unscramble refuses files with a
// *MismatchError or a *DisagreeError. For a disagreement, every rebuild listed
// that was made only from the files at the positions in untouched, given
// exactly as Scramble wrote them, must have been confirmed by all of them.
func expectRefused(t *testing.T, what string, files [][]byte, untouched []int) {
	t.Helper()
	res, err := Unscramble(files, Options{})
	var mismatch *MismatchError
	var disagree *DisagreeError
	switch {
	case errors.As(err, &mismatch):
	case errors.As(err, &disagree):
		for _, r := range disagree.Rebuilds {
			if isSubset(r.Used, untouched) && !isSubset(untouched, r.Confirmed) {
				t.Errorf("%s: a rebuild from untouched files %v was confirmed only by %v", what, r.Used, r.Confirmed)
			}
		}
	default:
		t.Fatalf("%s: got %v and %q, want a refusal", what, err, res.Secret.Content)
	}
	if res.Secret.Content != nil || res.Used != nil || res.Named != nil {
		t.Errorf("%s: a refusal came with a result", what)
	}
}

// expectAccepted fails the test unless Unscramble rebuilds s from files,
// naming exactly the files at the positions in named.
func expectAccepted(t *testing.T, what string, files [][]byte, opts Options, s Secret, named []int) Result {
	t.Helper()
	res, err := Unscramble(files, opts)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !sameSecret(res.Secret, s) {
		t.Fatalf("%s: rebuilt %q, want %q", what, res.Secret.Content, s.Content)
	}
	if !slices.Equal(res.Named, named) {
		t.Fatalf("%s: named %v, want %v", what, res.Named, named)
	}
	return res
}

// TestHonestRoundTrips gives Unscramble untouched shard files of random
// settings: random subsets of at least k of them, in random orders, with
// files given more than once. Each must be accepted from the first k
// different shards given, on the first try, with nothing named.
func TestHonestRoundTrips(t *testing.T) {
	rng := newRand(t)
	for range 40 {
		k := 2 + rng.IntN(4)
		n := k + rng.IntN(5)
		s := Secret{Kind: Text, Content: random(t, rng.IntN(300))}
		if rng.IntN(2) == 0 {
			s = Secret{Kind: File, Name: "taxes.pdf", Content: random(t, rng.IntN(6000))}
		}
		files := scrambleFiles(t, s, k, n)
		var given [][]byte
		for _, i := range rng.Perm(n)[:k+rng.IntN(n-k+1)] {
			given = append(given, files[i])
		}
		for range rng.IntN(3) {
			at := rng.IntN(len(given) + 1)
			given = slices.Insert(given, at, given[rng.IntN(len(given))])
		}
		// The first file given of each number is rebuilt from, and the
		// others are repeats of it.
		var first []int
		seen := map[byte]bool{}
		for i, f := range given {
			if !seen[f[8]] {
				seen[f[8]] = true
				first = append(first, i)
			}
		}
		what := fmt.Sprintf("%d of %d, %d files given", k, n, len(given))
		res := expectAccepted(t, what, given, Options{}, s, []int{})
		if res.Tried != 1 || !slices.Equal(res.Used, first[:k]) || res.Total != binomial(len(first), k) || len(res.Skipped) != 0 {
			t.Fatalf("%s: tried %d, used %v, %d combinations, skipped %v; want 1, %v, %d, none",
				what, res.Tried, res.Used, res.Total, res.Skipped, first[:k], binomial(len(first), k))
		}
	}
}

// TestRewrittenNumberRefused: a shard rewritten under another holder's number,
// given with untouched shards, is refused, and no rebuild from untouched
// shards alone is reported as rejected by any of them.
func TestRewrittenNumberRefused(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}
	files := scrambleFiles(t, s, 3, 5)
	n, length := 5, lengthOf(files[0])

	// Shard 4, with its number changed to 1 and its checksum computed again.
	plain := bytes.Clone(files[3])
	plain[8] = 1
	reseal(plain)

	// The strongest version: whoever holds shards 4 and 5 makes up shard
	// bytes and checks under number 1 that, with shards 2 and 3, rebuild a
	// block of their choosing, which the rewritten shard confirms, and which
	// they make shards 4 and 5 confirm too.
	block := madeUpBlock(t, other, n, length)
	setPadToConfirm(t, block, n, files[3])
	setPadToConfirm(t, block, n, files[4])
	forged := madeUp(t, files[3], 1, pick(files, 2, 3), block, n)

	for _, f := range [][]byte{plain, forged} {
		expectRefused(t, "the rewritten shard, then shards 2 and 3", [][]byte{f, files[1], files[2]}, []int{1, 2})
		expectRefused(t, "the rewritten shard, then shards 2 to 5", [][]byte{f, files[1], files[2], files[3], files[4]}, []int{1, 2, 3, 4})
		expectRefused(t, "shards 3, 2 and 5, then the rewritten shard", [][]byte{files[2], files[1], files[4], f}, []int{0, 1, 2})
	}
}

// TestMadeUpShardRefused: holders of k − 1 shards hand in their own shards and
// one they made up under an absent holder's number. Given with an untouched
// shard of someone else, they are refused, also when they give their own
// shards new checks. Without that shard, nothing could tell, as section 4.4
// of the white paper says, which shows that the refusal comes from it.
func TestMadeUpShardRefused(t *testing.T) {
	for _, c := range []struct {
		k, n   int
		held   []int // the attackers' shards
		absent int   // the number they make up a shard under
		honest int   // an untouched shard of someone else
	}{
		{2, 3, []int{3}, 1, 2},
		{3, 5, []int{4, 5}, 1, 2},
		{3, 5, []int{2, 3}, 1, 4},
		{4, 7, []int{5, 6, 7}, 2, 1},
	} {
		s := Secret{Kind: File, Name: "will.pdf", Content: random(t, 1000)}
		files := scrambleFiles(t, s, c.k, c.n)
		length := lengthOf(files[0])
		for _, rewrite := range []bool{false, true} {
			what := fmt.Sprintf("%d of %d, holders of %v, new checks %v", c.k, c.n, c.held, rewrite)
			held := make([][]byte, len(c.held))
			for i, j := range c.held {
				held[i] = bytes.Clone(files[j-1])
			}
			block := madeUpBlock(t, other, c.n, length)
			if !rewrite {
				for _, h := range held {
					setPadToConfirm(t, block, c.n, h)
				}
			}
			made := madeUp(t, held[0], c.absent, held, block, c.n)
			if rewrite {
				for _, h := range held {
					sealToConfirm(t, h, block, c.n, random(t, PadSize))
				}
			}
			attackers := append([][]byte{made}, held...)
			if res, err := Unscramble(attackers, Options{}); err != nil || !sameSecret(res.Secret, other) {
				t.Fatalf("%s: the attackers' own files should rebuild their block (the documented limit): %v", what, err)
			}

			honest := files[c.honest-1]
			last := append(slices.Clone(attackers), honest)
			first := append([][]byte{honest}, attackers...)
			untouchedLast, untouchedFirst := []int{len(attackers)}, []int{0}
			if !rewrite {
				for i := range held {
					untouchedLast = append(untouchedLast, 1+i)
					untouchedFirst = append(untouchedFirst, 2+i)
				}
				slices.Sort(untouchedLast)
			}
			expectRefused(t, what+", untouched shard last", last, untouchedLast)
			expectRefused(t, what+", untouched shard first", first, untouchedFirst)
		}
	}
}

// TestNoAnchorAccepted checks the documented limit (white paper section 4.4,
// "Why an anchor is needed"): someone who has read every file given, or wrote
// them all, can get any file accepted. No shard format can stop that; format 3
// needs one file given that they haven't read.
func TestNoAnchorAccepted(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	files := scrambleFiles(t, s, 2, 2)
	n, length := 2, lengthOf(files[0])
	keysAt, padsAt := length-perShard*n, length-PadSize*n

	// Having read both files, they know the block. They keep its naming keys,
	// set the pads so that both files confirm their own block, and change
	// shard 2's shard bytes and naming check to match.
	block := madeUpBlock(t, other, n, length)
	copy(block[keysAt:padsAt], rebuildOf(files[0], files[1])[keysAt:padsAt])
	setPadToConfirm(t, block, n, files[0])
	setPadToConfirm(t, block, n, files[1])
	changed := bytes.Clone(files[1])
	interpolate(dataOf(changed), []byte{0, 1}, [][]byte{block, dataOf(files[0])}, 2)
	sigma, err := mac.Sum(changed[:HeaderSize+length+PadSize+mac.TagSize], block[keysAt+KeySize:padsAt])
	if err != nil {
		t.Fatal(err)
	}
	copy(sigmaOf(changed), sigma[:])
	reseal(changed)
	expectAccepted(t, "both files read", [][]byte{files[0], changed}, Options{}, other, []int{})

	// Or they scramble something else with the same set ID.
	var set [16]byte
	copy(set[:], files[0][9:25])
	shards, err := Scramble(other, 2, 2, Randomness{Set: bytes.NewReader(set[:]), Coefficients: std.Coefficients})
	if err != nil {
		t.Fatal(err)
	}
	expectAccepted(t, "every file written by one party", filesOf(t, shards), Options{}, other, []int{})
}

// TestKnownBlockRefused is Theorem 1 of white paper section 4.4 at its
// strongest. The attackers have read k whole shard files, so they know the
// whole block: every naming key and check pad, the untouched shard's pad
// included. They replace those files with files that rebuild a block holding
// something else, with the true naming keys and check pads, and give each
// file checks under its own key that confirm that block. Given with one
// untouched shard that they have never read, first or last, and with a second
// one, their files are refused.
func TestKnownBlockRefused(t *testing.T) {
	for _, c := range []struct {
		k, n   int
		read   []int // the shards the attackers read and replace
		unread []int // untouched shards they have never read
	}{
		{3, 5, []int{1, 2, 3}, []int{4, 5}},
		{2, 3, []int{2, 3}, []int{1}},
		{4, 6, []int{3, 4, 5, 6}, []int{2, 1}},
	} {
		s := Secret{Kind: File, Name: "will.pdf", Content: random(t, 1000)}
		files := scrambleFiles(t, s, c.k, c.n)
		length := lengthOf(files[0])
		keysAt := length - perShard*c.n

		// From the k shards they read, they rebuild the true block, and lay
		// out something else in a block with the same naming keys and pads.
		read := pick(files, c.read...)
		block := madeUpBlock(t, other, c.n, length)
		copy(block[keysAt:], rebuildOf(read...)[keysAt:])

		// They keep the shard bytes of all but the last file they read, and
		// work out the last one's so that their files rebuild that block.
		// Then each file gets checks, under its own key, that confirm it.
		forged := make([][]byte, len(read))
		for i, f := range read {
			forged[i] = bytes.Clone(f)
		}
		last := forged[len(forged)-1]
		xs := []byte{0}
		ys := [][]byte{block}
		for _, f := range forged[:len(forged)-1] {
			xs = append(xs, f[8])
			ys = append(ys, dataOf(f))
		}
		interpolate(dataOf(last), xs, ys, last[8])
		for i, f := range forged {
			sealToConfirm(t, f, block, c.n, ownOf(read[i]))
		}

		// Without an untouched shard, nothing could tell (the documented
		// limit), which shows that the refusals below come from it.
		what := fmt.Sprintf("%d of %d, shards %v read and replaced", c.k, c.n, c.read)
		expectAccepted(t, what, forged, Options{}, other, []int{})
		unread := pick(files, c.unread...)
		anchorFirst := append([][]byte{unread[0]}, forged...)
		anchorLast := append(slices.Clone(forged), unread[0])
		expectRefused(t, what+", an untouched shard first", anchorFirst, []int{0})
		expectRefused(t, what+", an untouched shard last", anchorLast, []int{len(forged)})
		if len(unread) > 1 {
			bothFirst := append(slices.Clone(unread), forged...)
			bothLast := append(slices.Clone(forged), unread...)
			expectRefused(t, what+", two untouched shards first", bothFirst, []int{0, 1})
			expectRefused(t, what+", two untouched shards last", bothLast, []int{len(forged), len(forged) + 1})
		}
	}
}

// TestCancellingChangesNamed: two holders change their own shard bytes so that
// the changes cancel in one combination. Whatever the order, Unscramble
// rebuilds the true file and names exactly the two changed files.
func TestCancellingChangesNamed(t *testing.T) {
	s := Secret{Kind: File, Name: "taxes.pdf", Content: random(t, 3000)}
	files := scrambleFiles(t, s, 3, 6)

	// Shards 1 and 2 change by d1 and d2 with w1·d1 + w2·d2 = 0, where w1
	// and w2 are their weights in a rebuild from shards 1, 2 and 3.
	w := weights([]byte{1, 2, 3}, 0)
	one, two := bytes.Clone(files[0]), bytes.Clone(files[1])
	d1 := random(t, lengthOf(one))
	d1[0] |= 1
	mulAdd(dataOf(one), d1, 1)
	mulAdd(dataOf(two), d1, mul(w[0], inv(w[1])))
	reseal(one)
	reseal(two)
	if !bytes.Equal(rebuildOf(one, two, files[2]), rebuildOf(files[0], files[1], files[2])) {
		t.Fatal("the changes don't cancel")
	}

	for _, order := range [][]int{{1, 2, 3}, {1, 2, 3, 4, 5, 6}, {3, 1, 2}, {4, 1, 5, 2, 6, 3}, {6, 5, 4, 3, 2, 1}} {
		var given [][]byte
		var changed []int
		for i, j := range order {
			switch j {
			case 1:
				given = append(given, one)
				changed = append(changed, i)
			case 2:
				given = append(given, two)
				changed = append(changed, i)
			default:
				given = append(given, files[j-1])
			}
		}
		res := expectAccepted(t, fmt.Sprintf("shards %v", order), given, Options{}, s, changed)
		if len(order) == 3 && res.Tried != 1 {
			t.Errorf("shards %v: tried %d rebuilds, want 1", order, res.Tried)
		}
	}
}

// TestEveryLabelRewrittenRefused: changing the label of every shard given, and
// computing each checksum again, is refused, and so is changing it on one.
func TestEveryLabelRewrittenRefused(t *testing.T) {
	s := Secret{Kind: File, Name: "will.pdf", Content: random(t, 5000)}
	for _, hardware := range []bool{false, true} {
		shards, err := Scramble(s, 2, 3, Randomness{Set: std.Set, Coefficients: std.Coefficients, Hardware: hardware})
		if err != nil {
			t.Fatal(err)
		}
		files := filesOf(t, shards)
		relabelled := make([][]byte, len(files))
		for i, f := range files {
			relabelled[i] = bytes.Clone(f)
			relabelled[i][5] ^= flagHardware
			reseal(relabelled[i])
		}
		for _, given := range [][][]byte{relabelled, relabelled[:2], {relabelled[2], relabelled[0]}} {
			if _, err := Unscramble(given, Options{}); !errors.Is(err, ErrMismatch) {
				t.Fatalf("hardware %v, %d shards relabelled: got %v, want a mismatch", hardware, len(given), err)
			}
		}
		_, err = Unscramble([][]byte{files[0], relabelled[1]}, Options{})
		var conflict *ConflictError
		if !errors.As(err, &conflict) || conflict.Field != "flags" || conflict.First != 0 || conflict.Other != 1 {
			t.Fatalf("hardware %v, one shard relabelled: got %v, want a conflict about the flags", hardware, err)
		}
	}
}

// TestChangedAnchorRefused: changing an untouched shard's shard bytes is
// refused, whether or not its checksum is computed again, also when whoever
// holds the other shards changes them so that they confirm what is rebuilt.
func TestChangedAnchorRefused(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("my recovery phrase")}
	for _, kn := range [][2]int{{2, 2}, {3, 3}, {3, 5}} {
		k, n := kn[0], kn[1]
		files := scrambleFiles(t, s, k, n)
		length := lengthOf(files[0])
		anchor := bytes.Clone(files[0])
		dataOf(anchor)[7] ^= 0x10
		given := append([][]byte{anchor}, files[1:k]...)
		if _, err := Unscramble(given, Options{}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("%d of %d, the anchor changed: got %v, want it refused as damaged", k, n, err)
		}
		reseal(anchor)
		expectRefused(t, fmt.Sprintf("%d of %d, the anchor changed and its checksum computed again", k, n), given, nil)

		// The others change their files so that, with the changed anchor,
		// they rebuild a block of their choosing, which they confirm.
		block := madeUpBlock(t, other, n, length)
		others := make([][]byte, k-1)
		for i := range others {
			others[i] = bytes.Clone(files[i+1])
			setPadToConfirm(t, block, n, others[i])
		}
		xs := []byte{0, 1}
		ys := [][]byte{block, dataOf(anchor)}
		for _, o := range others[1:] {
			xs = append(xs, o[8])
			ys = append(ys, dataOf(o))
		}
		interpolate(dataOf(others[0]), xs, ys, others[0][8])
		reseal(others[0])
		given = append([][]byte{anchor}, others...)
		if !bytes.Equal(rebuildOf(given...), block) {
			t.Fatal("the changed files don't rebuild the made-up block")
		}
		expectRefused(t, fmt.Sprintf("%d of %d, the anchor and the others changed", k, n), given, nil)
	}
}

// TestBadShardGivenFirst: with 6 of 14 shards needed and a changed shard given
// first, Unscramble still rebuilds the file, on the 7th try, because it tries
// every combination of the first files before any that uses a later one.
func TestBadShardGivenFirst(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	files := scrambleFiles(t, s, 6, 14)
	bad := bytes.Clone(files[0])
	dataOf(bad)[0] ^= 1
	reseal(bad)
	given := append([][]byte{bad}, files[1:]...)
	res := expectAccepted(t, "6 of 14, a changed shard first", given, Options{}, s, []int{0})
	if res.Tried != 7 || !slices.Equal(res.Used, []int{1, 2, 3, 4, 5, 6}) || res.Total != maxCombinations+1 {
		t.Fatalf("tried %d, used %v, %d combinations; want 7, [1 2 3 4 5 6], 1001", res.Tried, res.Used, res.Total)
	}
}

// TestDuplicateNumbers checks how files with the same number are treated: a
// file with the same header and shard bytes as an earlier one is a repeat,
// which isn't rebuilt from but is checked; other files with the same number
// are all candidates, and no combination holds two of them.
func TestDuplicateNumbers(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}
	files := scrambleFiles(t, s, 2, 2)

	// The same file twice counts once.
	res := expectAccepted(t, "shard 1 twice", [][]byte{files[0], files[0], files[1]}, Options{}, s, []int{})
	if !slices.Equal(res.Used, []int{0, 2}) || res.Tried != 1 || res.Total != 1 {
		t.Fatalf("shard 1 twice: used %v, tried %d, %d combinations", res.Used, res.Tried, res.Total)
	}
	_, err := Unscramble([][]byte{files[0], files[0]}, Options{})
	var few *TooFewError
	if !errors.As(err, &few) || few.Required != 2 || few.Total != 2 || few.Given != 1 {
		t.Fatalf("shard 1 twice alone: got %v, want too few, with 1 number given", err)
	}

	// A copy of shard 1 with other shard bytes is a candidate too.
	changed := bytes.Clone(files[0])
	dataOf(changed)[3] ^= 0x40
	reseal(changed)
	res = expectAccepted(t, "shard 1, then a changed copy", [][]byte{files[0], changed, files[1]}, Options{}, s, []int{1})
	if !slices.Equal(res.Used, []int{0, 2}) || res.Tried != 1 || res.Total != 2 {
		t.Fatalf("shard 1, then a changed copy: used %v, tried %d, %d combinations", res.Used, res.Tried, res.Total)
	}
	res = expectAccepted(t, "a changed copy, then shard 1", [][]byte{changed, files[0], files[1]}, Options{}, s, []int{0})
	if !slices.Equal(res.Used, []int{1, 2}) || res.Tried != 2 || res.Total != 2 {
		t.Fatalf("a changed copy, then shard 1: used %v, tried %d, %d combinations", res.Used, res.Tried, res.Total)
	}

	// A copy of shard 1 with the same header and shard bytes but another own
	// key is a repeat, which isn't rebuilt from, but must confirm too.
	rekeyed := bytes.Clone(files[0])
	ownOf(rekeyed)[0] ^= 1
	reseal(rekeyed)
	_, err = Unscramble([][]byte{files[0], rekeyed, files[1]}, Options{})
	var disagree *DisagreeError
	if !errors.As(err, &disagree) || disagree.Tried != 1 || disagree.Total != 1 || len(disagree.Rebuilds) != 1 ||
		!slices.Equal(disagree.Rebuilds[0].Used, []int{0, 2}) || !slices.Equal(disagree.Rebuilds[0].Confirmed, []int{0, 2}) ||
		!slices.Equal(disagree.Rebuilds[0].Rejected, []int{1}) {
		t.Fatalf("a repeat with another own key: got %v (%+v), want a disagreement", err, disagree)
	}
}

// TestDamagedFiles: a damaged file is refused by default, naming every damaged
// file, and left out only when asked. A file that isn't a shard, or is in
// another version, is refused first, wherever it is.
func TestDamagedFiles(t *testing.T) {
	s := Secret{Kind: File, Name: "notes.txt", Content: []byte("I'll be back.\n")}
	files := scrambleFiles(t, s, 2, 3)
	damaged := make([][]byte, len(files))
	for i, f := range files {
		damaged[i] = bytes.Clone(f)
		dataOf(damaged[i])[100] ^= 1
	}

	_, err := Unscramble([][]byte{files[0], damaged[1], files[2]}, Options{})
	var dmg *DamagedError
	if !errors.As(err, &dmg) || !errors.Is(err, ErrDamaged) || !slices.Equal(dmg.Positions, []int{1}) {
		t.Fatalf("one damaged file: got %v, want it refused as damaged", err)
	}
	res := expectAccepted(t, "one damaged file, left out", [][]byte{files[0], damaged[1], files[2]}, Options{SkipDamaged: true}, s, []int{})
	if !slices.Equal(res.Skipped, []int{1}) || !slices.Equal(res.Used, []int{0, 2}) {
		t.Fatalf("one damaged file, left out: skipped %v, used %v", res.Skipped, res.Used)
	}

	both := [][]byte{damaged[0], damaged[1], files[2]}
	if _, err := Unscramble(both, Options{}); !errors.As(err, &dmg) || !slices.Equal(dmg.Positions, []int{0, 1}) {
		t.Fatalf("two damaged files: got %v, want both named", err)
	}
	res, err = Unscramble(both, Options{SkipDamaged: true})
	var few *TooFewError
	if !errors.As(err, &few) || few.Required != 2 || few.Total != 3 || few.Given != 1 || !slices.Equal(res.Skipped, []int{0, 1}) {
		t.Fatalf("two damaged files, left out: got %v, %+v, skipped %v", err, few, res.Skipped)
	}
	res, err = Unscramble(damaged, Options{SkipDamaged: true})
	if !errors.As(err, &few) || *few != (TooFewError{}) || !slices.Equal(res.Skipped, []int{0, 1, 2}) {
		t.Fatalf("every file damaged, left out: got %v, %+v, skipped %v", err, few, res.Skipped)
	}
	if _, err := Unscramble(nil, Options{}); !errors.As(err, &few) || *few != (TooFewError{}) {
		t.Fatalf("no files: got %v", err)
	}

	// Not a shard, or another version, comes first.
	version2 := bytes.Clone(files[1])
	version2[4] = 2
	reseal(version2)
	for _, c := range []struct {
		given    [][]byte
		position int
		version  int // 0 for a file that isn't a shard
	}{
		{[][]byte{damaged[0], files[1], []byte("not a shard"), version2}, 2, 0},
		{[][]byte{damaged[0], version2, []byte("not a shard")}, 1, 2},
	} {
		for _, opts := range []Options{{}, {SkipDamaged: true}} {
			_, err := Unscramble(c.given, opts)
			var fe *FileError
			var v *VersionError
			switch {
			case !errors.As(err, &fe) || fe.Position != c.position:
				t.Fatalf("got %v, want a file error for file %d", err, c.position)
			case c.version == 0 && !errors.Is(err, ErrNotShard):
				t.Fatalf("got %v, want not a shard", err)
			case c.version != 0 && (!errors.As(err, &v) || v.Version != c.version):
				t.Fatalf("got %v, want version %d", err, c.version)
			}
		}
	}
}

// withLength returns a copy of the shard file f with L set to length: the
// header's length field, the shard bytes cut or padded with zeros, the same
// checks, and the checksum computed again.
func withLength(f []byte, length int) []byte {
	b := make([]byte, Overhead+length)
	copy(b, f[:HeaderSize])
	binary.LittleEndian.PutUint64(b[25:HeaderSize], uint64(length))
	copy(b[HeaderSize:HeaderSize+length], dataOf(f))
	copy(b[HeaderSize+length:], f[HeaderSize+lengthOf(f):len(f)-SumSize])
	reseal(b)
	return b
}

// TestParseRefusals checks every reason Parse refuses a file (white paper
// section 10), each case changing only what it says.
func TestParseRefusals(t *testing.T) {
	files := scrambleFiles(t, Secret{Kind: Text, Content: []byte("hello")}, 2, 3)
	good := files[2]
	length := lengthOf(good)
	edit := func(change func(b []byte)) []byte {
		b := bytes.Clone(good)
		change(b)
		reseal(b)
		return b
	}
	cases := []struct {
		what string
		b    []byte
		want error
	}{
		{"nothing", nil, ErrNotShard},
		{"three bytes of the magic", []byte("OXS"), ErrNotShard},
		{"another magic", edit(func(b []byte) { b[3] = '2' }), ErrNotShard},
		{"the magic only", []byte("OXS1"), ErrDamaged},
		{"shorter than a header", good[:HeaderSize-1], ErrDamaged},
		{"a header only", good[:HeaderSize], ErrDamaged},
		{"version 2", edit(func(b []byte) { b[4] = 2 }), ErrVersion},
		{"version 2, a header only", edit(func(b []byte) { b[4] = 2 })[:HeaderSize], ErrVersion},
		{"version 4", edit(func(b []byte) { b[4] = 4 }), ErrVersion},
		{"one byte short", good[:len(good)-1], ErrDamaged},
		{"one byte short, checksum computed again", func() []byte { b := bytes.Clone(good[:len(good)-1]); reseal(b); return b }(), ErrDamaged},
		{"one byte long", append(bytes.Clone(good), 0), ErrDamaged},
		{"length field 2^64 − 1", edit(func(b []byte) { binary.LittleEndian.PutUint64(b[25:HeaderSize], math.MaxUint64) }), ErrDamaged},
		{"length field 16 more", edit(func(b []byte) { binary.LittleEndian.PutUint64(b[25:HeaderSize], uint64(length+16)) }), ErrDamaged},
		{"checksum", func() []byte { b := bytes.Clone(good); b[len(b)-1] ^= 1; return b }(), ErrDamaged},
		{"flag bit 1", edit(func(b []byte) { b[5] = 2 }), ErrDamaged},
		{"flags 0x81", edit(func(b []byte) { b[5] = 0x81 }), ErrDamaged},
		{"k = 1", edit(func(b []byte) { b[6] = 1 }), ErrDamaged},
		{"k more than n", edit(func(b []byte) { b[6] = 4 }), ErrDamaged},
		{"n = 1", edit(func(b []byte) { b[7] = 1 }), ErrDamaged},
		{"number 0", edit(func(b []byte) { b[8] = 0 }), ErrDamaged},
		{"number more than n", edit(func(b []byte) { b[8] = 4 }), ErrDamaged},
		{"the own key's top bit", edit(func(b []byte) { b[HeaderSize+length+PadSize-1] |= 0x80 }), ErrDamaged},
		{"L less than 4096", withLength(good, MinLength-16), ErrDamaged},
		{"L not a multiple of 16", withLength(good, MinLength+8), ErrDamaged},
		{"L less than 10 + 48n", edit(func(b []byte) { b[7] = 255 }), ErrDamaged},
		{"L less than 10 + 48n, just", edit(func(b []byte) { b[7] = 86 }), ErrDamaged},
	}
	for _, c := range cases {
		_, err := Parse(c.b)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.what, err, c.want)
		}
		var v *VersionError
		if errors.As(err, &v) && v.Version != int(c.b[4]) {
			t.Errorf("%s: version %d, want %d", c.what, v.Version, c.b[4])
		}
	}

	// What Parse accepts, MarshalBinary writes back the same.
	for _, b := range append(files, withLength(good, MinLength+16), edit(func(b []byte) { b[7] = 85 })) {
		s, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.MarshalBinary()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("shard %d didn't round trip: %v", s.Number, err)
		}
	}
}

// TestRandomChanges flips random bits in random shard files given in random
// ways. Whatever is given, Unscramble must never rebuild a wrong file, never
// name a file given as Scramble wrote it, and always accept untouched files.
func TestRandomChanges(t *testing.T) {
	rng := newRand(t)
	s := Secret{Kind: File, Name: "a.txt", Content: random(t, 200)}
	settings := [][2]int{{2, 2}, {2, 3}, {3, 5}, {4, 6}}
	sets := make([][][]byte, len(settings))
	for i, kn := range settings {
		sets[i] = scrambleFiles(t, s, kn[0], kn[1])
	}
	for trial := range 200 {
		which := rng.IntN(len(settings))
		k, n := settings[which][0], settings[which][1]
		files := sets[which]
		count := k + rng.IntN(n+2-k)
		given := make([][]byte, count)
		from := make([]int, count)
		for i := range given {
			from[i] = rng.IntN(n)
			given[i] = bytes.Clone(files[from[i]])
		}
		for range rng.IntN(4) {
			f := given[rng.IntN(count)]
			at := rng.IntN(len(f))
			if rng.IntN(2) == 0 {
				// The header, or the checks and checksum at the end.
				at = rng.IntN(HeaderSize)
				if rng.IntN(2) == 0 {
					at = len(f) - 1 - rng.IntN(ChecksSize+SumSize)
				}
			}
			f[at] ^= 1 << rng.IntN(8)
		}
		var changed []int
		numbers := map[int]bool{}
		for i, f := range given {
			if !bytes.Equal(f, files[from[i]]) {
				changed = append(changed, i)
				if rng.IntN(2) == 0 {
					reseal(f)
				}
			}
			numbers[from[i]] = true
		}
		opts := Options{SkipDamaged: rng.IntN(2) == 0}
		res, err := Unscramble(given, opts)
		what := fmt.Sprintf("trial %d: %d of %d, shards %v, changed %v, %+v", trial, k, n, from, changed, opts)
		if err != nil {
			if len(changed) == 0 && len(numbers) >= k {
				t.Fatalf("%s: untouched files refused: %v", what, err)
			}
			continue
		}
		if !sameSecret(res.Secret, s) {
			t.Fatalf("%s: rebuilt a wrong file", what)
		}
		if !isSubset(res.Named, changed) {
			t.Fatalf("%s: named %v, but only %v were changed", what, res.Named, changed)
		}
	}
}

// TestShardHoldsNoKeyOrPad: no shard file holds any naming key or check pad,
// which only the shared block holds, and each own key is in its own file
// only.
func TestShardHoldsNoKeyOrPad(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	for _, kn := range [][2]int{{2, 2}, {3, 5}, {2, 16}} {
		k, n := kn[0], kn[1]
		need, err := Need(s, k, n)
		if err != nil {
			t.Fatal(err)
		}
		rnd := random(t, need)
		shards, err := Scramble(s, k, n, Randomness{Set: std.Set, Coefficients: bytes.NewReader(rnd)})
		if err != nil {
			t.Fatal(err)
		}
		files := filesOf(t, shards)
		ownAt := need - PadSize*n
		for j := 1; j <= n; j++ {
			key := rnd[KeySize*(j-1) : KeySize*j]
			rawPad := rnd[KeySize*n+PadSize*(j-1) : KeySize*n+PadSize*j]
			pad := bytes.Clone(rawPad)
			pad[PadSize-1] &= 0x7f
			own := bytes.Clone(rnd[ownAt+PadSize*(j-1) : ownAt+PadSize*j])
			own[PadSize-1] &= 0x7f
			for i, f := range files {
				if bytes.Contains(f, key) || bytes.Contains(f, pad) || bytes.Contains(f, rawPad) {
					t.Fatalf("%d of %d: shard %d holds the naming key or check pad of shard %d", k, n, i+1, j)
				}
				if bytes.Contains(f, own) != (i == j-1) {
					t.Fatalf("%d of %d: shard %d holding shard %d's own key is %v", k, n, i+1, j, bytes.Contains(f, own))
				}
			}
		}
	}
}

// refCombinations lists, the slow way, every combination of k positions in
// numbers that hold k different numbers: every subset, sorted in the order of
// white paper section 10.
func refCombinations(numbers []byte, k int) [][]int {
	var all [][]int
	if k < 1 || k > len(numbers) {
		return nil
	}
	subsets(len(numbers), k, func(c []int) {
		seen := map[byte]bool{}
		for _, p := range c {
			if seen[numbers[p]] {
				return
			}
			seen[numbers[p]] = true
		}
		all = append(all, slices.Clone(c))
	})
	slices.SortFunc(all, func(a, b []int) int {
		for i := len(a) - 1; i >= 0; i-- {
			if a[i] != b[i] {
				return a[i] - b[i]
			}
		}
		return 0
	})
	return all
}

// listCombinations returns what combinations gives, up to limit of them.
func listCombinations(numbers []byte, k, limit int) [][]int {
	var got [][]int
	combinations(numbers, k, func(c []int) bool {
		got = append(got, slices.Clone(c))
		return len(got) < limit
	})
	return got
}

// TestCandidateOrder checks the order in which Unscramble tries combinations:
// it depends only on the numbers and positions of the files given.
func TestCandidateOrder(t *testing.T) {
	// The example in the white paper.
	got := listCombinations([]byte{1, 2, 3, 4}, 2, 100)
	want := [][]int{{0, 1}, {0, 2}, {1, 2}, {0, 3}, {1, 3}, {2, 3}}
	if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
		t.Fatalf("four candidates, k = 2: got %v, want %v", got, want)
	}

	rng := newRand(t)
	for range 3000 {
		numbers := make([]byte, 1+rng.IntN(9))
		for i := range numbers {
			numbers[i] = byte(1 + rng.IntN(6))
		}
		k := 1 + rng.IntN(5)
		want := refCombinations(numbers, k)
		if got := listCombinations(numbers, k, 1000); !slices.EqualFunc(got, want, slices.Equal[[]int]) {
			t.Fatalf("numbers %v, k = %d: got %v, want %v", numbers, k, got, want)
		}
		if got := countCombinations(numbers, k); got != len(want) {
			t.Fatalf("numbers %v, k = %d: counted %d combinations, want %d", numbers, k, got, len(want))
		}
		if len(want) > 1 {
			if got := listCombinations(numbers, k, 2); len(got) != 2 {
				t.Fatalf("numbers %v, k = %d: didn't stop after 2", numbers, k)
			}
		}
	}

	distinctNumbers := make([]byte, 20)
	for i := range distinctNumbers {
		distinctNumbers[i] = byte(i + 1)
	}
	for _, c := range []struct {
		numbers []byte
		k, want int
	}{
		{distinctNumbers, 3, maxCombinations + 1},
		{distinctNumbers[:14], 6, maxCombinations + 1},
		{distinctNumbers[:13], 4, 715},
		{[]byte{1, 1, 2, 2, 3, 3}, 3, 8},
		{[]byte{5, 5, 5}, 2, 0},
	} {
		if got := countCombinations(c.numbers, c.k); got != c.want {
			t.Errorf("numbers %v, k = %d: counted %d, want %d", c.numbers, c.k, got, c.want)
		}
	}

	// Unscramble tries them in that order, whatever the files hold: here
	// every rebuild is right, but the last file never confirms one.
	s := Secret{Kind: Text, Content: []byte("hello")}
	files := scrambleFiles(t, s, 2, 3)
	rekeyed := bytes.Clone(files[2])
	ownOf(rekeyed)[1] ^= 4
	reseal(rekeyed)
	_, err := Unscramble([][]byte{files[1], files[0], rekeyed}, Options{})
	var disagree *DisagreeError
	if !errors.As(err, &disagree) || disagree.Tried != 3 || disagree.Total != 3 || len(disagree.Rebuilds) != 3 {
		t.Fatalf("got %v, want a disagreement after 3 rebuilds", err)
	}
	for i, used := range [][]int{{0, 1}, {0, 2}, {1, 2}} {
		r := disagree.Rebuilds[i]
		if !slices.Equal(r.Used, used) || !slices.Equal(r.Confirmed, []int{0, 1}) || !slices.Equal(r.Rejected, []int{2}) {
			t.Fatalf("rebuild %d: %+v, want it rebuilt from %v, confirmed by 0 and 1 and rejected by 2", i, r, used)
		}
	}

	// It stops after 1,000, and lists only the first 4.
	many := scrambleFiles(t, s, 3, 20)
	for i := 2; i < len(many); i++ {
		ownOf(many[i])[0] ^= 1
		reseal(many[i])
	}
	_, err = Unscramble(many, Options{})
	if !errors.As(err, &disagree) || disagree.Tried != maxCombinations || disagree.Total != maxCombinations+1 || len(disagree.Rebuilds) != maxListed {
		t.Fatalf("3 of 20: got %v, want a disagreement after 1,000 of more than 1,000", err)
	}
	if !slices.Equal(disagree.Rebuilds[0].Used, []int{0, 1, 2}) || !slices.Equal(disagree.Rebuilds[3].Used, []int{1, 2, 3}) {
		t.Fatalf("3 of 20: listed %+v", disagree.Rebuilds)
	}
}

// TestChecksNeverPrint checks that printing a Shard, or its checks, in any
// way never shows its own key, own check or naming check, nor its shard
// bytes, also when the Shard is inside something else that is printed.
func TestChecksNeverPrint(t *testing.T) {
	files := scrambleFiles(t, Secret{Kind: Text, Content: []byte("hello")}, 2, 2)
	sh, err := Parse(files[0])
	if err != nil {
		t.Fatal(err)
	}
	// A Shard prints only its header fields. Inside something fmt can't
	// call its methods on, its fields are printed one by one, the shard
	// bytes included, but never the checks.
	type holder struct {
		shard  Shard
		shards []Shard
	}
	show := func(verbs []string, xs ...any) string {
		var out bytes.Buffer
		for _, verb := range verbs {
			for _, x := range xs {
				fmt.Fprintf(&out, verb, x)
			}
		}
		fmt.Fprint(&out, xs...)
		fmt.Fprintln(&out, xs...)
		return out.String()
	}
	// The usual verbs, and ones that don't suit a Shard, which make fmt
	// print what it can by reflection.
	usual := []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d"}
	odd := []string{"%T", "%p", "%t", "%c", "%U", "%e"}
	c := sh.checks()
	// The function that holds the checks, printed as a value.
	var checksFunc any = sh.checks
	direct := show(usual, sh, &sh, []Shard{sh}, []*Shard{&sh}, c, &c)
	all := direct + show(odd, sh, &sh, []Shard{sh}, c, &c) +
		show(append(usual, odd...), holder{sh, []Shard{sh}}, &holder{shard: sh}, checksFunc)
	parts := []struct {
		name    string
		b       []byte
		printed string
	}{
		{"own key", ownOf(files[0]), all},
		{"own check", tauOf(files[0]), all},
		{"naming check", sigmaOf(files[0]), all},
		{"shard bytes", dataOf(files[0])[:16], direct},
	}
	for _, p := range parts {
		var goSyntax []string
		for _, c := range p.b[:6] {
			goSyntax = append(goSyntax, fmt.Sprintf("%#x", c))
		}
		for i, form := range []string{
			string(p.b),
			hex.EncodeToString(p.b),
			strings.ToUpper(hex.EncodeToString(p.b)),
			strings.Trim(fmt.Sprint(p.b[:6]), "[]"),
			strings.Join(goSyntax, ", "),
		} {
			if strings.Contains(p.printed, form) {
				// The output isn't shown: it may hold the very bytes
				// that must not be shown, and unprintable ones.
				t.Fatalf("printing a shard shows its %s, in form %d", p.name, i)
			}
		}
	}
	if !strings.Contains(direct, hiddenChecks) {
		t.Fatal("printing a shard doesn't show the placeholder for its checks")
	}
}

// TestConflicts checks which refusal Unscramble gives for files that disagree
// about how they were made, and which positions it reports, counting from the
// first file not left out.
func TestConflicts(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("hello")}
	files := scrambleFiles(t, s, 2, 3)
	damaged := bytes.Clone(files[0])
	damaged[40] ^= 1

	// A shard with the same set ID, settings and label, but a longer block.
	var set [16]byte
	copy(set[:], files[0][9:25])
	longer, err := Scramble(Secret{Kind: Text, Content: random(t, 5000)}, 2, 3, Randomness{Set: bytes.NewReader(set[:]), Coefficients: std.Coefficients})
	if err != nil {
		t.Fatal(err)
	}
	long := filesOf(t, longer)[1]
	if lengthOf(long) == lengthOf(files[0]) {
		t.Fatal("the longer shard has the same length")
	}
	foreign := scrambleFiles(t, s, 2, 3)[1]

	edited := func(change func(b []byte)) []byte {
		b := bytes.Clone(files[1])
		change(b)
		reseal(b)
		return b
	}
	for _, c := range []struct {
		other []byte
		field string
	}{
		{edited(func(b []byte) { b[5] ^= flagHardware }), "flags"},
		{edited(func(b []byte) { b[5] ^= flagHardware; b[6] = 3 }), "flags"},
		{edited(func(b []byte) { b[6] = 3 }), "k"},
		{edited(func(b []byte) { b[7] = 4 }), "n"},
		{long, "length"},
		{foreign, ""},
	} {
		given := [][]byte{damaged, files[2], c.other, foreign}
		_, err := Unscramble(given, Options{SkipDamaged: true})
		var conflict *ConflictError
		var mixed *MixedError
		switch {
		case c.field == "":
			if !errors.As(err, &mixed) || mixed.First != 1 || mixed.Other != 2 {
				t.Errorf("another scramble: got %v, want different scrambles at 1 and 2", err)
			}
		case !errors.As(err, &conflict) || conflict.First != 1 || conflict.Other != 2 || conflict.Field != c.field:
			t.Errorf("%s: got %v (%+v), want a conflict about %s at 1 and 2", c.field, err, conflict, c.field)
		}
	}
}

// TestRefusalCounts checks what a mismatch reports.
func TestRefusalCounts(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("hello")}
	files := scrambleFiles(t, s, 3, 5)
	for _, f := range files {
		dataOf(f)[0] ^= 1
		reseal(f)
	}
	_, err := Unscramble(files, Options{})
	var mismatch *MismatchError
	if !errors.As(err, &mismatch) || !errors.Is(err, ErrMismatch) || mismatch.Tried != 10 || mismatch.Total != 10 {
		t.Fatalf("every shard changed: got %v, want a mismatch after 10 of 10", err)
	}
}
