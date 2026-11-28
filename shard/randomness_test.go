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

// TestNeed checks that Need says exactly how many coefficient bytes Scramble
// reads: required − 1 for each byte of the shared block.
func TestNeed(t *testing.T) {
	secrets := []Secret{
		{Kind: Text, Content: []byte("Hasta la vista, baby")},
		{Kind: File, Name: "notes.txt", Content: []byte("I'll be back.\n")},
		{Kind: File, Name: "big.bin", Content: random(t, 200000)},
		{Kind: Folder, Name: "Documents", Content: random(t, 70000)},
	}
	for _, s := range secrets {
		for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}, {5, 5}} {
			k, n := kn[0], kn[1]
			need, err := Need(s, k)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := encode(s)
			if err != nil {
				t.Fatal(err)
			}
			if need != (k-1)*len(plain) {
				t.Fatalf("%q, %d of %d: Need says %d, want %d", s.Name, k, n, need, (k-1)*len(plain))
			}
			set := &counter{r: rand.Reader}
			coefficients := &counter{r: rand.Reader}
			if _, err := Scramble(s, k, n, Randomness{Set: set, Coefficients: coefficients}); err != nil {
				t.Fatal(err)
			}
			if set.n != 16 || coefficients.n != need {
				t.Fatalf("%q, %d of %d: Scramble read %d bytes for the set ID and %d coefficients, want 16 and %d",
					s.Name, k, n, set.n, coefficients.n, need)
			}
		}
	}
	if _, err := Need(Secret{Kind: Text}, 1); !errors.Is(err, ErrSettings) {
		t.Errorf("Need with 1 required: got %v, want ErrSettings", err)
	}
	if _, err := Need(Secret{Kind: File, Name: "a/b"}, 2); !errors.Is(err, ErrName) {
		t.Errorf("Need with an unsafe name: got %v, want ErrName", err)
	}
}

// TestSetIDIsSeparate checks that the set ID comes from Randomness.Set alone,
// and the coefficients from Randomness.Coefficients alone.
func TestSetIDIsSeparate(t *testing.T) {
	s := Secret{Kind: Text, Content: []byte("correct horse battery staple")}
	set := []byte("openxor test set")
	need, err := Need(s, 3)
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
// error and no shards when the coefficients stop part way, also after the
// first 64 KiB chunk.
func TestScrambleStopsWhenRandomnessFails(t *testing.T) {
	s := Secret{Kind: File, Name: "big.bin", Content: random(t, 200000)}
	for _, n := range []int{0, 100, 70000, 150000} {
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
// Unscramble refuses shards whose labels disagree; and that the label is
// information, not protection: someone who changes it on every shard, and
// computes the checksums again, isn't stopped.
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
		if _, _, err := Unscramble(shards); err != nil {
			t.Fatal(err)
		}

		// One shard relabelled: refused, as changed after it was made.
		relabelled := shards[1]
		relabelled.Hardware = !hardware
		var conflict *ConflictError
		if _, _, err := Unscramble([]Shard{shards[0], relabelled}); !errors.As(err, &conflict) || conflict.Other != 1 {
			t.Fatalf("hardware %v, one shard relabelled: got %v, want a ConflictError", hardware, err)
		}

		// Every shard relabelled the same way: nothing can tell.
		all := roundTrip(t, []Shard{shards[0], shards[2]})
		for i := range all {
			all[i].Hardware = !hardware
		}
		all = roundTrip(t, all)
		got, _, err := Unscramble(all)
		if err != nil || !bytes.Equal(got.Content, s.Content) || all[0].Hardware == hardware {
			t.Fatalf("hardware %v, every shard relabelled: %v", hardware, err)
		}
	}
}
