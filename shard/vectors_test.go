// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"openxor.com/internal/vectors"
	"openxor.com/mac"
)

// vectorFile is testdata/vectors.json: the published shard test vectors, laid
// out as appendix A.4 of the white paper says. scripts/check_shard_vectors.py
// checks them again with a second implementation, written from the white
// paper alone.
//
// TestVectorFileMatchesInputs computes the vectors from vectorInputs. If the
// shard format changes on purpose, that test fails and prints the new file,
// base64-encoded, on log lines that start with VECTORS; decode it into
// testdata/vectors.json and update appendix A.4.
type vectorFile struct {
	About           string        `json:"about"`
	Format          int           `json:"format"`
	AboutRandomness string        `json:"about_randomness"`
	Vectors         []shardVector `json:"vectors"`
}

// shardVector is one test of the shard format: Content, of kind Kind ("text",
// "file" or "folder") and called FileName, scrambled into Total shards, any
// Required of which rebuild it, with the set ID Set, the Need random bytes
// Randomness and the label Hardware. Block is the shared block, of Length
// bytes, and Shards are the shards, shard 1 first. Negative are cases for
// unscramble.
type shardVector struct {
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	FileName   string         `json:"file_name,omitempty"`
	Content    vectors.Hex    `json:"content"`
	Required   int            `json:"required"`
	Total      int            `json:"total"`
	Hardware   bool           `json:"hardware"`
	Set        vectors.Hex    `json:"set"`
	Need       int            `json:"need"`
	Randomness vectors.Hex    `json:"randomness"`
	Length     int            `json:"length"`
	Block      vectors.Hex    `json:"block"`
	Shards     []vectorShard  `json:"shards"`
	Negative   []negativeCase `json:"negative"`
}

// vectorShard is one shard of a vector: its naming key, check pad, own key,
// own check, naming check, header and whole file.
type vectorShard struct {
	Number int         `json:"number"`
	K      vectors.Hex `json:"K"`
	S      vectors.Hex `json:"s"`
	R      vectors.Hex `json:"r"`
	Tau    vectors.Hex `json:"tau"`
	Sigma  vectors.Hex `json:"sigma"`
	Header vectors.Hex `json:"header"`
	File   vectors.Hex `json:"file"`
}

// negativeCase gives unscramble files of which at least one isn't as scramble
// made it, or files given in a way that must be refused, and says what
// unscramble must do.
type negativeCase struct {
	Name        string      `json:"name"`
	Given       []givenFile `json:"given"`
	SkipDamaged bool        `json:"skip_damaged"`
	Expect      outcome     `json:"expect"`
}

// givenFile is one file given to unscramble: either File, a whole file, or
// the file of shard number Shard, of the vector at position Vector if given,
// with Edits made to it, cut to Cut bytes if given, and with its checksum
// kept or computed again.
type givenFile struct {
	File     vectors.Hex `json:"file,omitempty"`
	Shard    *int        `json:"shard,omitempty"`
	Vector   *int        `json:"vector,omitempty"`
	Edits    []fileEdit  `json:"edits,omitempty"`
	Cut      *int        `json:"cut,omitempty"`
	Checksum string      `json:"checksum,omitempty"`
}

// fileEdit writes Bytes over a file from Offset.
type fileEdit struct {
	Offset int         `json:"offset"`
	Bytes  vectors.Hex `json:"bytes"`
}

// outcome is what unscramble must do with a negative case. Only the keys that
// appendix A.4 gives for the outcome are present.
type outcome struct {
	Outcome      string    `json:"outcome"`
	Error        string    `json:"error,omitempty"`
	Skipped      *[]int    `json:"skipped,omitempty"`
	Used         *[]int    `json:"used,omitempty"`
	Named        *[]int    `json:"named,omitempty"`
	Tried        *int      `json:"tried,omitempty"`
	Combinations *int      `json:"combinations,omitempty"`
	Position     *int      `json:"position,omitempty"`
	Version      *int      `json:"version,omitempty"`
	Damaged      *[]int    `json:"damaged,omitempty"`
	First        *int      `json:"first,omitempty"`
	Other        *int      `json:"other,omitempty"`
	Field        string    `json:"field,omitempty"`
	Required     *int      `json:"required,omitempty"`
	Made         *int      `json:"made,omitempty"`
	Numbers      *int      `json:"numbers,omitempty"`
	Rebuilds     []rebuild `json:"rebuilds,omitempty"`
}

// rebuild is one rebuild listed for a disagreement.
type rebuild struct {
	Used      []int `json:"used"`
	Confirmed []int `json:"confirmed"`
	Rejected  []int `json:"rejected"`
}

const vectorsAbout = "openxor shard test vectors for shard format 3, from appendix A.4 of the openxor " +
	"white paper. Byte strings are lowercase hexadecimal, and positions count from 0. The random bytes " +
	"come from the test pad, which is not random, so shards made this way must never be used for real secrets."

const aboutRandomness = "The randomness of each vector is test pad bytes 0 to need - 1, where need is " +
	"(k - 1) * L + 64 * n: block i of the test pad is SHA-256 of the 16 ASCII bytes \"openxor test pad\" " +
	"followed by i as 8 little-endian bytes. Scramble reads them in this order: the naming keys, 32 bytes " +
	"for each shard; the check pads, 16 bytes for each shard, each stored with its top bit cleared; the " +
	"sharing coefficients, (k - 1) * L bytes, read 65,536 bytes of the block at a time, for a chunk of m " +
	"bytes first the m coefficients of x, then the m coefficients of x^2, and so on; and last the own keys, " +
	"16 bytes for each shard, each with its top bit cleared. Every block here is shorter than 65,536 bytes. " +
	"The set ID, 000102030405060708090a0b0c0d0e0f in every vector, isn't part of the randomness."

// vectorSet is the set ID of every vector.
var vectorSet = [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

// counting returns the bytes 0, 1, 2, … 255, 0, 1, … n bytes in all.
func counting(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// vectorInputs are what the published vectors scramble, and how.
var vectorInputs = []struct {
	name     string
	secret   Secret
	k, n     int
	hardware bool
}{
	{"typed secret, 2 of 2, labelled hardware randomness", Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}, 2, 2, true},
	{"typed secret, 3 of 5, labelled hardware randomness", Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}, 3, 5, true},
	{"file notes.txt, 2 of 2, labelled standard randomness", Secret{Kind: File, Name: "notes.txt", Content: []byte("I'll be back.\n")}, 2, 2, false},
	{"file notes.txt, 3 of 5, labelled hardware randomness", Secret{Kind: File, Name: "notes.txt", Content: []byte("I'll be back.\n")}, 3, 5, true},
	{"file counting.bin, 3 of 5, a block longer than 4,096 bytes, labelled hardware randomness", Secret{Kind: File, Name: "counting.bin", Content: counting(5000)}, 3, 5, true},
	{"typed secret, 2 of 16, labelled hardware randomness", Secret{Kind: Text, Content: []byte("Hasta la vista, baby")}, 2, 16, true},
}

// givenInput says how a negative case makes one file it gives: file as it
// is, or the file of shard number shard, of the vector at position from − 1
// if from isn't 0, with the byte at offset at changed if change is set, the
// bytes set written from at if set isn't nil, cut to cut bytes if cut isn't
// 0, and its checksum computed again if recompute is set.
type givenInput struct {
	file      []byte
	shard     int
	from      int
	at        int
	change    bool
	set       []byte
	cut       int
	recompute bool
}

// negativeInput is a negative case before its files are written out.
type negativeInput struct {
	name   string
	given  []givenInput
	skip   bool
	expect outcome
}

func intp(i int) *int {
	return &i
}

func positions(p ...int) *[]int {
	l := append([]int{}, p...)
	return &l
}

func acceptedOutcome(used, named []int, tried, combinations int, skipped ...int) outcome {
	return outcome{Outcome: "accepted", Skipped: positions(skipped...), Used: positions(used...), Named: positions(named...),
		Tried: intp(tried), Combinations: intp(combinations)}
}

func refusedOutcome(err string, skipped ...int) outcome {
	return outcome{Outcome: "refused", Error: err, Skipped: positions(skipped...)}
}

func tooFewOutcome(required, made, numbers int, skipped ...int) outcome {
	o := refusedOutcome("too_few", skipped...)
	o.Required, o.Made, o.Numbers = intp(required), intp(made), intp(numbers)
	return o
}

func mismatchOutcome(tried, combinations int, skipped ...int) outcome {
	o := refusedOutcome("mismatch", skipped...)
	o.Tried, o.Combinations = intp(tried), intp(combinations)
	return o
}

func disagreeOutcome(tried, combinations int, rebuilds ...rebuild) outcome {
	o := refusedOutcome("disagree")
	o.Tried, o.Combinations, o.Rebuilds = intp(tried), intp(combinations), rebuilds
	return o
}

func pairOutcome(err string, first, other int, field string, skipped ...int) outcome {
	o := refusedOutcome(err, skipped...)
	o.First, o.Other, o.Field = intp(first), intp(other), field
	return o
}

// negatives returns the negative cases of the vector at position v, whose
// blocks are length bytes long. Their expected outcomes are worked out by
// hand from section 10 of the white paper.
func negatives(v, length int) []negativeInput {
	keep := func(j int) givenInput {
		return givenInput{shard: j}
	}
	changed := func(j, at int) givenInput {
		return givenInput{shard: j, at: at, change: true, recompute: true}
	}
	damaged := func(j, at int) givenInput {
		return givenInput{shard: j, at: at, change: true}
	}
	set := func(j, at int, b ...byte) givenInput {
		return givenInput{shard: j, at: at, set: b, recompute: true}
	}
	data, own, tau, sigma := HeaderSize, HeaderSize+length, HeaderSize+length+PadSize, HeaderSize+length+PadSize+mac.TagSize
	switch v {
	case 0:
		return []negativeInput{
			{"shard 2's shard bytes changed, checksum computed again", []givenInput{keep(1), changed(2, data+100)}, false, mismatchOutcome(1, 1)},
			{"shard 2 damaged", []givenInput{keep(1), damaged(2, data+100)}, false, outcome{Outcome: "refused", Error: "damaged", Damaged: positions(1)}},
			{"shard 2 damaged, left out", []givenInput{keep(1), damaged(2, data+100)}, true, tooFewOutcome(2, 2, 1, 1)},
			{"every label changed", []givenInput{changed(1, 5), changed(2, 5)}, false, mismatchOutcome(1, 1)},
			{"one label changed", []givenInput{keep(1), changed(2, 5)}, false, pairOutcome("conflict", 0, 1, "flags")},
			{"shard 1 twice", []givenInput{keep(1), keep(1)}, false, tooFewOutcome(2, 2, 1)},
			{"nothing given", nil, false, tooFewOutcome(0, 0, 0)},
			{"a file that isn't a shard", []givenInput{keep(1), {file: []byte("hello")}}, false, outcome{Outcome: "refused", Error: "not_shard", Position: intp(1)}},
			{"shard 2 in version 2", []givenInput{keep(1), {shard: 2, at: 4, set: []byte{2}}}, false, outcome{Outcome: "refused", Error: "version", Position: intp(1), Version: intp(2)}},
			{"shard 2 with another set ID", []givenInput{keep(1), set(2, 9, 0xff, 0xee)}, false, pairOutcome("mixed", 0, 1, "")},
			{"shard 2 with the top bit of its own key set", []givenInput{keep(1), set(2, own+PadSize-1, 0xff)}, false, outcome{Outcome: "refused", Error: "damaged", Damaged: positions(1)}},
			{"shard 2 cut by one byte", []givenInput{keep(1), {shard: 2, cut: Overhead + length - 1}}, false, outcome{Outcome: "refused", Error: "damaged", Damaged: positions(1)}},
			{"shard 2's own key changed", []givenInput{keep(1), changed(2, own)}, false, disagreeOutcome(1, 1, rebuild{Used: []int{0, 1}, Confirmed: []int{0}, Rejected: []int{1}})},
			{"shard 1's own check changed", []givenInput{changed(1, tau), keep(2)}, false, disagreeOutcome(1, 1, rebuild{Used: []int{0, 1}, Confirmed: []int{1}, Rejected: []int{0}})},
			{"shard 2's naming check changed", []givenInput{keep(1), changed(2, sigma)}, false, acceptedOutcome([]int{0, 1}, []int{1}, 1, 1)},
			{"shard 2 of the file notes.txt, 2 of 2, which has the same set ID", []givenInput{keep(1), {shard: 2, from: 3}}, false, pairOutcome("conflict", 0, 1, "flags")},
		}
	case 1:
		return []negativeInput{
			{"shard 1 changed, given first with the others", []givenInput{changed(1, data), keep(2), keep(3), keep(4), keep(5)}, false, acceptedOutcome([]int{1, 2, 3}, []int{0}, 4, 10)},
			{"shard 4 renumbered as shard 1", []givenInput{set(4, 8, 1), keep(2), keep(3)}, false, mismatchOutcome(1, 1)},
			{"shard 1, then shard 1 changed", []givenInput{keep(1), changed(1, data), keep(2), keep(3)}, false, acceptedOutcome([]int{0, 2, 3}, []int{1}, 1, 2)},
			{"shard 1, then shard 1 with another own key", []givenInput{keep(1), changed(1, own), keep(2), keep(3)}, false,
				disagreeOutcome(1, 1, rebuild{Used: []int{0, 2, 3}, Confirmed: []int{0, 2, 3}, Rejected: []int{1}})},
			{"shard 2 damaged", []givenInput{keep(1), damaged(2, data+7), keep(3), keep(4)}, false, outcome{Outcome: "refused", Error: "damaged", Damaged: positions(1)}},
			{"shard 2 damaged, left out", []givenInput{keep(1), damaged(2, data+7), keep(3), keep(4)}, true, acceptedOutcome([]int{0, 2, 3}, []int{}, 1, 1, 1)},
			{"shard 2 says 2 shards rebuild it", []givenInput{keep(1), set(2, 6, 2)}, false, pairOutcome("conflict", 0, 1, "k")},
			{"shard 2 says 6 shards were made", []givenInput{keep(1), set(2, 7, 6)}, false, pairOutcome("conflict", 0, 1, "n")},
			{"shard 2 of the file counting.bin, which has the same set ID and settings", []givenInput{keep(1), {shard: 2, from: 5}}, false, pairOutcome("conflict", 0, 1, "length")},
			{"too few", []givenInput{keep(2), keep(4)}, false, tooFewOutcome(3, 5, 2)},
			{"shard 1 with another own key, given first with the others", []givenInput{changed(1, own), keep(2), keep(3), keep(4), keep(5)}, false,
				disagreeOutcome(10, 10,
					rebuild{Used: []int{0, 1, 2}, Confirmed: []int{1, 2, 3, 4}, Rejected: []int{0}},
					rebuild{Used: []int{0, 1, 3}, Confirmed: []int{1, 2, 3, 4}, Rejected: []int{0}},
					rebuild{Used: []int{0, 2, 3}, Confirmed: []int{1, 2, 3, 4}, Rejected: []int{0}},
					rebuild{Used: []int{1, 2, 3}, Confirmed: []int{1, 2, 3, 4}, Rejected: []int{0}})},
			{"shard 1 damaged and left out, then shard 3 with another set ID", []givenInput{damaged(1, data+40), keep(2), set(3, 9, 0xff)}, true, pairOutcome("mixed", 1, 2, "", 0)},
			{"every shard changed", []givenInput{changed(1, data), changed(2, data), changed(3, data), changed(4, data), changed(5, data)}, false, mismatchOutcome(10, 10)},
		}
	case 2:
		return []negativeInput{
			{"both shards, the other way round", []givenInput{keep(2), keep(1)}, false, acceptedOutcome([]int{0, 1}, []int{}, 1, 1)},
			{"shard 1 changed", []givenInput{changed(1, data+50), keep(2)}, false, mismatchOutcome(1, 1)},
		}
	case 3:
		return []negativeInput{
			{"shards 5, 3 and 1", []givenInput{keep(5), keep(3), keep(1)}, false, acceptedOutcome([]int{0, 1, 2}, []int{}, 1, 1)},
			{"shard 3 changed, given second", []givenInput{keep(1), changed(3, data+9), keep(2), keep(4)}, false, acceptedOutcome([]int{0, 2, 3}, []int{1}, 3, 4)},
		}
	case 4:
		return []negativeInput{
			{"all five", []givenInput{keep(1), keep(2), keep(3), keep(4), keep(5)}, false, acceptedOutcome([]int{0, 1, 2}, []int{}, 1, 10)},
			{"every label changed", []givenInput{changed(1, 5), changed(2, 5), changed(3, 5)}, false, mismatchOutcome(1, 1)},
		}
	case 5:
		every := make([]givenInput, 16)
		for i := range every {
			every[i] = keep(i + 1)
		}
		return []negativeInput{
			{"shards 16 and 1", []givenInput{keep(16), keep(1)}, false, acceptedOutcome([]int{0, 1}, []int{}, 1, 1)},
			{"shard 3 changed, given first with shards 7 and 9", []givenInput{changed(3, data), keep(7), keep(9)}, false, acceptedOutcome([]int{1, 2}, []int{0}, 3, 3)},
			{"all 16", every, false, acceptedOutcome([]int{0, 1}, []int{}, 1, 120)},
		}
	}
	return nil
}

// formatCase returns a negative case whose files every one confirm, but
// whose block has a kind that isn't 1, 2 or 3: shards made from the block of
// in with its first byte changed, from the same randomness.
func formatCase(t *testing.T, secret Secret, k, n int, hardware bool, randomness []byte) negativeCase {
	t.Helper()
	block, err := encode(secret, n)
	if err != nil {
		t.Fatal(err)
	}
	block[0] = 7
	length := len(block)
	copy(block[length-perShard*n:], randomness[:perShard*n])
	for j := range n {
		block[length-PadSize*(n-j)+PadSize-1] &= 0x7f
	}
	files, err := makeFiles(block, vectorSet, k, n, hardware, bytes.NewReader(randomness[perShard*n:]))
	if err != nil {
		t.Fatal(err)
	}
	c := negativeCase{Name: "every shard confirms a block of an unknown kind", Expect: refusedOutcome("format")}
	for _, f := range files[:k] {
		c.Given = append(c.Given, givenFile{File: f})
	}
	return c
}

// layOut returns the shared block of secret in n shards, with the naming keys
// and check pads read from randomness, as section 10 of the white paper says.
func layOut(t *testing.T, secret Secret, n int, randomness []byte) []byte {
	t.Helper()
	block, err := encode(secret, n)
	if err != nil {
		t.Fatal(err)
	}
	length := len(block)
	copy(block[length-perShard*n:], randomness[:perShard*n])
	for j := range n {
		block[length-PadSize*(n-j)+PadSize-1] &= 0x7f
	}
	return block
}

// generateVectors computes every vector from vectorInputs with Scramble.
// testdata/vectors.json must hold exactly what it returns.
func generateVectors(t *testing.T) *vectorFile {
	t.Helper()
	f := &vectorFile{About: vectorsAbout, Format: Version, AboutRandomness: aboutRandomness}
	files := make([][][]byte, len(vectorInputs))
	for i, in := range vectorInputs {
		need, err := Need(in.secret, in.k, in.n)
		if err != nil {
			t.Fatal(err)
		}
		randomness := vectors.TestPad(0, need)
		shards, err := Scramble(in.secret, in.k, in.n, Randomness{
			Set:          bytes.NewReader(vectorSet[:]),
			Coefficients: bytes.NewReader(randomness),
			Hardware:     in.hardware,
		})
		if err != nil {
			t.Fatal(err)
		}
		block := layOut(t, in.secret, in.n, randomness)
		length := len(block)
		v := shardVector{
			Name:       in.name,
			Kind:       kindName(in.secret.Kind),
			FileName:   in.secret.Name,
			Content:    in.secret.Content,
			Required:   in.k,
			Total:      in.n,
			Hardware:   in.hardware,
			Set:        vectorSet[:],
			Need:       need,
			Randomness: randomness,
			Length:     length,
			Block:      block,
		}
		keysAt, padsAt := length-perShard*in.n, length-PadSize*in.n
		files[i] = filesOf(t, shards)
		for j, b := range files[i] {
			v.Shards = append(v.Shards, vectorShard{
				Number: j + 1,
				K:      block[keysAt+KeySize*j : keysAt+KeySize*(j+1)],
				S:      block[padsAt+PadSize*j : padsAt+PadSize*(j+1)],
				R:      ownOf(b),
				Tau:    tauOf(b),
				Sigma:  sigmaOf(b),
				Header: b[:HeaderSize],
				File:   b,
			})
		}
		f.Vectors = append(f.Vectors, v)
	}
	for i, in := range vectorInputs {
		v := &f.Vectors[i]
		v.Negative = []negativeCase{}
		for _, c := range negatives(i, v.Length) {
			out := negativeCase{Name: c.name, Given: []givenFile{}, SkipDamaged: c.skip, Expect: c.expect}
			for _, g := range c.given {
				out.Given = append(out.Given, writeGiven(t, files, i, g))
			}
			v.Negative = append(v.Negative, out)
		}
		if i == 0 {
			v.Negative = append(v.Negative, formatCase(t, in.secret, in.k, in.n, in.hardware, v.Randomness))
		}
	}
	return f
}

// kindName returns how the vectors write a kind of secret.
func kindName(k Kind) string {
	switch k {
	case File:
		return "file"
	case Folder:
		return "folder"
	}
	return "text"
}

// writeGiven writes out how a negative case of the vector at position v makes
// a file. files are every vector's shard files.
func writeGiven(t *testing.T, files [][][]byte, v int, g givenInput) givenFile {
	t.Helper()
	if g.file != nil {
		return givenFile{File: g.file}
	}
	out := givenFile{Shard: intp(g.shard), Checksum: "keep"}
	src := v
	if g.from != 0 {
		src = g.from - 1
		out.Vector = intp(src)
	}
	b := files[src][g.shard-1]
	switch {
	case g.change:
		out.Edits = []fileEdit{{Offset: g.at, Bytes: []byte{b[g.at] ^ 0x01}}}
	case g.set != nil:
		out.Edits = []fileEdit{{Offset: g.at, Bytes: g.set}}
	}
	if g.cut != 0 {
		out.Cut = intp(g.cut)
	}
	if g.recompute {
		out.Checksum = "recompute"
	}
	return out
}

// givenBytes makes the file that g describes, for the vector at position v.
func givenBytes(t *testing.T, f *vectorFile, v int, g givenFile) []byte {
	t.Helper()
	if g.Shard == nil {
		if g.Vector != nil || g.Edits != nil || g.Cut != nil || g.Checksum != "" {
			t.Fatalf("a whole file given with changes: %+v", g)
		}
		return bytes.Clone(g.File)
	}
	if g.File != nil {
		t.Fatal("a file given both whole and as a shard")
	}
	src := v
	if g.Vector != nil {
		src = *g.Vector
	}
	b := bytes.Clone(f.Vectors[src].Shards[*g.Shard-1].File)
	for _, e := range g.Edits {
		if e.Offset < 0 || e.Offset+len(e.Bytes) > len(b) {
			t.Fatalf("an edit past the end of the file: %+v", e)
		}
		copy(b[e.Offset:], e.Bytes)
	}
	if g.Cut != nil {
		b = b[:*g.Cut]
	}
	switch g.Checksum {
	case "recompute":
		reseal(b)
	case "keep":
	default:
		t.Fatalf("checksum %q", g.Checksum)
	}
	return b
}

// outcomeOf writes what Unscramble did as a negative case's outcome.
func outcomeOf(res Result, err error) outcome {
	skipped := res.Skipped
	var fe *FileError
	var v *VersionError
	var dmg *DamagedError
	var mixed *MixedError
	var conflict *ConflictError
	var few *TooFewError
	var mismatch *MismatchError
	var disagree *DisagreeError
	switch {
	case err == nil:
		return acceptedOutcome(res.Used, res.Named, res.Tried, res.Total, skipped...)
	case errors.As(err, &fe) && errors.As(err, &v):
		return outcome{Outcome: "refused", Error: "version", Position: intp(fe.Position), Version: intp(v.Version)}
	case errors.As(err, &fe) && errors.Is(err, ErrNotShard):
		return outcome{Outcome: "refused", Error: "not_shard", Position: intp(fe.Position)}
	case errors.As(err, &dmg):
		return outcome{Outcome: "refused", Error: "damaged", Damaged: positions(dmg.Positions...)}
	case errors.As(err, &mixed):
		return pairOutcome("mixed", mixed.First, mixed.Other, "", skipped...)
	case errors.As(err, &conflict):
		return pairOutcome("conflict", conflict.First, conflict.Other, conflict.Field, skipped...)
	case errors.As(err, &few):
		return tooFewOutcome(few.Required, few.Total, few.Given, skipped...)
	case errors.As(err, &mismatch):
		return mismatchOutcome(mismatch.Tried, mismatch.Total, skipped...)
	case errors.As(err, &disagree):
		o := disagreeOutcome(disagree.Tried, disagree.Total)
		o.Skipped = positions(skipped...)
		for _, r := range disagree.Rebuilds {
			o.Rebuilds = append(o.Rebuilds, rebuild{Used: r.Used, Confirmed: r.Confirmed, Rejected: r.Rejected})
		}
		return o
	case errors.Is(err, ErrFormat):
		return refusedOutcome("format", skipped...)
	}
	return outcome{Outcome: "refused", Error: err.Error()}
}

// encodeVectors writes f as testdata/vectors.json lays it out: indented with
// two spaces, with a final newline.
func encodeVectors(t *testing.T, f any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// loadVectors reads testdata/vectors.json.
func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestVectorFileMatchesInputs(t *testing.T) {
	want := encodeVectors(t, generateVectors(t))
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err == nil && bytes.Equal(raw, want) {
		return
	}
	t.Error("testdata/vectors.json doesn't match the shard vectors computed from their inputs. " +
		"If the change is on purpose, join the VECTORS lines below, decode them from base64 " +
		"into testdata/vectors.json, and update appendix A.4 of the white paper.")
	b64 := base64.StdEncoding.EncodeToString(want)
	for i := 0; i < len(b64); i += 4000 {
		t.Logf("VECTORS %s", b64[i:min(i+4000, len(b64))])
	}
}

// TestVectors checks the published vectors as appendix A.4 of the white paper
// says a checker does, with this package: the block, every shard's keys,
// checks and file, a rebuild from every combination, an unscramble of all
// the shards, and every negative case.
func TestVectors(t *testing.T) {
	f := loadVectors(t)
	if f.Format != Version || len(f.Vectors) == 0 {
		t.Fatalf("format %d with %d vectors", f.Format, len(f.Vectors))
	}
	for vi, v := range f.Vectors {
		secret := Secret{Kind: Text, Name: v.FileName, Content: v.Content}
		switch v.Kind {
		case "file":
			secret.Kind = File
		case "folder":
			secret.Kind = Folder
		}
		k, n := v.Required, v.Total
		need, err := Need(secret, k, n)
		if err != nil || need != v.Need || len(v.Randomness) != need || !bytes.Equal(v.Randomness, vectors.TestPad(0, need)) {
			t.Fatalf("%s: Need gives %d, %v; the vector needs %d and has %d random bytes, which must be the test pad's first", v.Name, need, err, v.Need, len(v.Randomness))
		}
		block := layOut(t, secret, n, v.Randomness)
		length := len(block)
		if length != v.Length || !bytes.Equal(block, v.Block) {
			t.Fatalf("%s: the block isn't laid out as section 10 says", v.Name)
		}
		keysAt, padsAt := length-perShard*n, length-PadSize*n
		coefficients := v.Randomness[perShard*n : perShard*n+(k-1)*length]
		shares, err := Split(block, k, n, bytes.NewReader(coefficients))
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Shards) != n {
			t.Fatalf("%s: %d shards, want %d", v.Name, len(v.Shards), n)
		}
		ownAt := need - PadSize*n
		files := make([][]byte, n)
		for j, sh := range v.Shards {
			key := block[keysAt+KeySize*j : keysAt+KeySize*(j+1)]
			pad := block[padsAt+PadSize*j : padsAt+PadSize*(j+1)]
			own := bytes.Clone(v.Randomness[ownAt+PadSize*j : ownAt+PadSize*(j+1)])
			own[PadSize-1] &= 0x7f
			header := make([]byte, HeaderSize)
			writeHeader(header, vectorSet, v.Hardware, k, n, j+1, length)
			tau, err := mac.Sum(append(bytes.Clone(header), block[:padsAt]...), append(bytes.Clone(own), pad...))
			if err != nil {
				t.Fatal(err)
			}
			named := append(append(append(bytes.Clone(header), shares[j]...), own...), tau[:]...)
			sigma, err := mac.Sum(named, key)
			if err != nil {
				t.Fatal(err)
			}
			file := append(append(named, sigma[:]...), make([]byte, SumSize)...)
			reseal(file)
			if sh.Number != j+1 || !bytes.Equal(sh.K, key) || !bytes.Equal(sh.S, pad) || !bytes.Equal(sh.R, own) ||
				!bytes.Equal(sh.Tau, tau[:]) || !bytes.Equal(sh.Sigma, sigma[:]) || !bytes.Equal(sh.Header, header) || !bytes.Equal(sh.File, file) {
				t.Fatalf("%s: shard %d isn't as section 10 says", v.Name, j+1)
			}
			p, err := Parse(sh.File)
			if err != nil || p.Number != j+1 || p.Required != k || p.Total != n || p.Hardware != v.Hardware || !bytes.Equal(p.Set[:], v.Set) {
				t.Fatalf("%s: shard %d doesn't parse with its header: %v", v.Name, j+1, err)
			}
			files[j] = sh.File
		}
		if vi == 0 {
			// The worked example in appendix A.4.
			if keysAt != 4000 || padsAt != 4064 || !bytes.Equal(block[keysAt:], vectors.TestPad(0, 96)) || shares[0][0] != 0xd2 || shares[1][0] != 0xba {
				t.Fatalf("%s: isn't the worked example of appendix A.4", v.Name)
			}
		}
		if binomial(n, k) <= maxCombinations {
			subsets(n, k, func(c []int) {
				xs := make([]byte, k)
				ys := make([][]byte, k)
				for j, i := range c {
					xs[j] = byte(i + 1)
					ys[j] = shares[i]
				}
				if b, err := Combine(xs, ys); err != nil || !bytes.Equal(b, block) {
					t.Fatalf("%s: shards %v don't rebuild the block", v.Name, c)
				}
			})
		}
		res, err := Unscramble(files, Options{})
		first := make([]int, k)
		for i := range first {
			first[i] = i
		}
		if err != nil || !sameSecret(res.Secret, secret) || len(res.Named) != 0 || res.Tried != 1 || len(res.Skipped) != 0 || !equalInts(res.Used, first) {
			t.Fatalf("%s: all %d shards don't unscramble as they should: %v", v.Name, n, err)
		}
		for _, c := range v.Negative {
			given := make([][]byte, len(c.Given))
			for i, g := range c.Given {
				given[i] = givenBytes(t, f, vi, g)
			}
			res, err := Unscramble(given, Options{SkipDamaged: c.SkipDamaged})
			if err == nil && !sameSecret(res.Secret, secret) {
				t.Fatalf("%s, %s: accepted a different secret", v.Name, c.Name)
			}
			got, want := encodeVectors(t, outcomeOf(res, err)), encodeVectors(t, c.Expect)
			if !bytes.Equal(got, want) {
				t.Errorf("%s, %s: got\n%s\nwant\n%s", v.Name, c.Name, got, want)
			}
		}
	}
}

// equalInts reports whether a and b hold the same numbers in the same order.
func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
