// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

// counter counts the bytes read through it.
type counter struct {
	r io.Reader
	n int
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestNeed checks that Need says exactly how many random bytes Scramble
// reads: required − 1 for each byte of the shared block, and 64 for each
// shard.
func TestNeed(t *testing.T) {
	secrets := []Secret{
		{Kind: Text, Content: []byte("Hasta la vista, baby")},
		{Kind: File, Name: "notes.txt", Content: []byte("I'll be back.\n")},
		{Kind: File, Name: "big.bin", Content: random(t, 200000)},
		{Kind: Folder, Name: "Documents", Content: random(t, 70000)},
	}
	for _, s := range secrets {
		for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}, {5, 5}, {2, 90}} {
			k, n := kn[0], kn[1]
			need, err := Need(s, k, n)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := encode(s, n)
			if err != nil {
				t.Fatal(err)
			}
			if want := (k-1)*len(plain) + 64*n; need != want {
				t.Fatalf("%q, %d of %d: Need says %d, want %d", s.Name, k, n, need, want)
			}
			set := &counter{r: rand.Reader}
			others := &counter{r: rand.Reader}
			if _, err := Scramble(s, k, n, Randomness{Set: set, Coefficients: others}); err != nil {
				t.Fatal(err)
			}
			if set.n != 16 || others.n != need {
				t.Fatalf("%q, %d of %d: Scramble read %d bytes for the set ID and %d others, want 16 and %d",
					s.Name, k, n, set.n, others.n, need)
			}
		}
	}
	for _, kn := range [][2]int{{1, 2}, {3, 2}, {2, 256}, {0, 0}} {
		if _, err := Need(Secret{Kind: Text}, kn[0], kn[1]); !errors.Is(err, ErrSettings) {
			t.Errorf("Need with %d of %d: got %v, want ErrSettings", kn[0], kn[1], err)
		}
	}
	if _, err := Need(Secret{Kind: File, Name: "a/b"}, 2, 2); !errors.Is(err, ErrName) {
		t.Errorf("Need with an unsafe name: got %v, want ErrName", err)
	}
	// From 86 shards on, even an empty secret needs a block longer than
	// 4096 bytes, for the naming keys and check pads.
	for _, c := range []struct{ n, length int }{{85, MinLength}, {86, 4352}, {255, 12288}} {
		if got := blockLen(fieldsLen(Secret{Kind: Text}, c.n)); got != c.length {
			t.Errorf("an empty secret in %d shards: block of %d bytes, want %d", c.n, got, c.length)
		}
	}
}

// TestRandomnessOrder checks the order in which Scramble reads its random
// bytes (white paper section 10): the naming keys, the check pads, the
// sharing coefficients and last the own keys, with the top bit of each check
// pad and own key cleared.
func TestRandomnessOrder(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}
	k, n := 3, 5
	need, err := Need(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	// Every check pad and own key read has its top bit set, which Scramble
	// must clear.
	rnd := random(t, need)
	for j := range n {
		rnd[KeySize*n+PadSize*j+PadSize-1] |= 0x80
		rnd[need-PadSize*(n-j)+PadSize-1] |= 0x80
	}
	shards, err := Scramble(s, k, n, Randomness{Set: rand.Reader, Coefficients: bytes.NewReader(rnd)})
	if err != nil {
		t.Fatal(err)
	}
	files := filesOf(t, shards)
	block := rebuildOf(files[:k]...)
	length := len(block)
	want, err := encode(s, n)
	if err != nil {
		t.Fatal(err)
	}
	copy(want[length-perShard*n:], rnd[:perShard*n])
	for j := range n {
		want[length-PadSize*(n-j)+PadSize-1] &= 0x7f
	}
	if !bytes.Equal(block, want) {
		t.Fatal("the block doesn't hold the naming keys and then the check pads, as read")
	}
	xs := make([]byte, n)
	for i := range xs {
		xs[i] = byte(i + 1)
	}
	coefficients := rnd[perShard*n : perShard*n+(k-1)*length]
	shares, err := Split(block, k, n, bytes.NewReader(coefficients))
	if err != nil {
		t.Fatal(err)
	}
	ownAt := perShard*n + (k-1)*length
	for i, f := range files {
		if !bytes.Equal(dataOf(f), shares[i]) {
			t.Fatalf("shard %d isn't shared with the coefficients read after the check pads", i+1)
		}
		own := bytes.Clone(rnd[ownAt+PadSize*i : ownAt+PadSize*(i+1)])
		own[PadSize-1] &= 0x7f
		if !bytes.Equal(ownOf(f), own) {
			t.Fatalf("shard %d's own key isn't the bytes read last", i+1)
		}
	}
	if ownAt+PadSize*n != need {
		t.Fatalf("the own keys end at %d, not at %d", ownAt+PadSize*n, need)
	}
}

// TestSetIDIsSeparate checks that the set ID comes from Randomness.Set alone,
// and the coefficients from Randomness.Coefficients alone.
func TestSetIDIsSeparate(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	set := []byte("openxor test set")
	need, err := Need(s, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	shards, err := Scramble(s, 3, 5, Randomness{Set: bytes.NewReader(set), Coefficients: bytes.NewReader(random(t, need))})
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range shards {
		if !bytes.Equal(sh.Set[:], set) {
			t.Fatalf("shard %d has set ID %x, want %x", sh.Number, sh.Set, set)
		}
	}
	if _, err := Scramble(s, 3, 5, Randomness{Set: bytes.NewReader(set)}); err == nil {
		t.Fatal("Scramble with no reader for the coefficients should fail")
	}
}

// failsAfter gives n random bytes, then fails.
type failsAfter struct{ n int }

var errBroke = errors.New("the randomness broke")

func (f *failsAfter) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errBroke
	}
	k := min(len(p), f.n)
	rand.Read(p[:k])
	f.n -= k
	return k, nil
}

// TestScrambleStopsWhenRandomnessFails checks that Scramble returns the
// error and no shards when the random bytes stop part way: in the naming
// keys, in the check pads, in the coefficients, also after the first 64 KiB
// chunk, and in the own keys.
func TestScrambleStopsWhenRandomnessFails(t *testing.T) {
	s := Secret{Kind: File, Name: "big.bin", Content: random(t, 200000)}
	need, err := Need(s, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 50, 100, 70000, 150000, need - 40, need - 1} {
		shards, err := Scramble(s, 2, 3, Randomness{Set: rand.Reader, Coefficients: &failsAfter{n: n}})
		if !errors.Is(err, errBroke) || shards != nil {
			t.Fatalf("coefficients failing after %d bytes: got %d shards and %v", n, len(shards), err)
		}
	}
	if _, err := Scramble(s, 2, 3, Randomness{Set: &failsAfter{n: 8}, Coefficients: rand.Reader}); !errors.Is(err, errBroke) {
		t.Fatalf("set ID failing: got %v", err)
	}
}

// TestHardwareLabel checks that every shard carries the label it was made
// with, in byte 5 of the file, through MarshalBinary and Parse; that
// Unscramble refuses shards whose labels disagree; and that, since each
// shard's own check covers its header, changing the label on every shard,
// and computing the checksums again, is refused too.
func TestHardwareLabel(t *testing.T) {
	s := Secret{Kind: File, Name: "will.pdf", Content: random(t, 5000)}
	for _, hardware := range []bool{false, true} {
		shards, err := Scramble(s, 2, 3, Randomness{Set: rand.Reader, Coefficients: rand.Reader, Hardware: hardware})
		if err != nil {
			t.Fatal(err)
		}
		for _, sh := range shards {
			b, err := sh.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			want := byte(0)
			if hardware {
				want = 1
			}
			if b[5] != want {
				t.Fatalf("hardware %v: flags byte %#x, want %#x", hardware, b[5], want)
			}
			back, err := Parse(b)
			if err != nil || back.Hardware != hardware {
				t.Fatalf("hardware %v: read back %v, %v", hardware, back.Hardware, err)
			}
		}
		if _, err := Unscramble(filesOf(t, shards), Options{}); err != nil {
			t.Fatal(err)
		}

		// One shard relabelled: refused, as changed after it was made.
		relabelled := shards[1]
		relabelled.Hardware = !hardware
		var conflict *ConflictError
		if _, err := Unscramble(filesOf(t, []Shard{shards[0], relabelled}), Options{}); !errors.As(err, &conflict) || conflict.Other != 1 || conflict.Field != "flags" {
			t.Fatalf("hardware %v, one shard relabelled: got %v, want a ConflictError", hardware, err)
		}

		// Every shard relabelled the same way: refused, because no shard
		// confirms a rebuild under a header it wasn't made with.
		all := roundTrip(t, []Shard{shards[0], shards[2]})
		for i := range all {
			all[i].Hardware = !hardware
		}
		if _, err := Unscramble(filesOf(t, all), Options{}); !errors.Is(err, ErrMismatch) {
			t.Fatalf("hardware %v, every shard relabelled: got %v, want a mismatch", hardware, err)
		}
	}
}
