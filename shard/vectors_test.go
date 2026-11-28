// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"openxor.com/internal/vectors"
)

// vectorFile is testdata/vectors.json: the published shard test vectors
// (white paper appendix A.4). scripts/check_shard_vectors.py checks them
// again with a second implementation, written from the white paper alone.
//
// TestVectorFileMatchesInputs computes the vectors from vectorInputs. If the
// shard format changes on purpose, that test fails and prints the new file,
// base64-encoded, on log lines that start with VECTORS; decode it into
// testdata/vectors.json and update appendix A.4.
type vectorFile struct {
	About        string        `json:"about"`
	Coefficients string        `json:"coefficients"`
	Vectors      []shardVector `json:"vectors"`
}

// shardVector is one test of the shard format: Content, of kind Kind ("text"
// or "file") and called FileName, scrambled into Total shards, any Required
// of which rebuild it, with the set ID Set, the coefficients Coefficients and
// the label Hardware. Block is the shared block, and Shards are the shard
// files, shard 1 first.
type shardVector struct {
	Name         string        `json:"name"`
	Kind         string        `json:"kind"`
	FileName     string        `json:"file_name,omitempty"`
	Content      vectors.Hex   `json:"content"`
	Required     int           `json:"required"`
	Total        int           `json:"total"`
	Hardware     bool          `json:"hardware"`
	Set          vectors.Hex   `json:"set"`
	Coefficients vectors.Hex   `json:"coefficients"`
	Block        vectors.Hex   `json:"block"`
	Shards       []vectors.Hex `json:"shards"`
}

const vectorsAbout = "openxor shard test vectors, from appendix A.4 of the openxor white paper. " +
	"Byte strings are lowercase hexadecimal. The coefficients come from the test pad, which is not " +
	"random, so shards made this way must never be used for real secrets."

const coefficientsText = "The coefficients of each vector are the first (k - 1) * L bytes of the test pad, " +
	"where L is the length of the block: block i of the test pad is SHA-256 of the 16 ASCII bytes " +
	"\"openxor test pad\" followed by i as 8 little-endian bytes. They are read 65,536 bytes of the block " +
	"at a time: for a chunk of m bytes, first the m coefficients of x, one for each byte of the chunk, " +
	"then the m coefficients of x^2, and so on. Every block here is shorter than 65,536 bytes, so " +
	"coefficient j of byte b is byte (j - 1) * L + b of the coefficients."

// vectorSet is the set ID of every vector.
var vectorSet = [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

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
}

// generateVectors computes every vector from vectorInputs with Scramble.
// testdata/vectors.json must hold exactly what it returns.
func generateVectors(t *testing.T) *vectorFile {
	t.Helper()
	f := &vectorFile{About: vectorsAbout, Coefficients: coefficientsText}
	for _, in := range vectorInputs {
		need, err := Need(in.secret, in.k)
		if err != nil {
			t.Fatal(err)
		}
		coefficients := vectors.TestPad(0, need)
		shards, err := Scramble(in.secret, in.k, in.n, Randomness{
			Set:          bytes.NewReader(vectorSet[:]),
			Coefficients: bytes.NewReader(coefficients),
			Hardware:     in.hardware,
		})
		if err != nil {
			t.Fatal(err)
		}
		block, err := encode(in.secret)
		if err != nil {
			t.Fatal(err)
		}
		v := shardVector{
			Name:         in.name,
			Kind:         "text",
			FileName:     in.secret.Name,
			Content:      in.secret.Content,
			Required:     in.k,
			Total:        in.n,
			Hardware:     in.hardware,
			Set:          vectorSet[:],
			Coefficients: coefficients,
			Block:        block,
		}
		if in.secret.Kind == File {
			v.Kind = "file"
		}
		for _, sh := range shards {
			b, err := sh.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			v.Shards = append(v.Shards, b)
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f
}

// encodeVectors writes f as testdata/vectors.json lays it out: indented with
// two spaces, with a final newline.
func encodeVectors(t *testing.T, f *vectorFile) []byte {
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
	if have := encodeVectors(t, loadVectors(t)); bytes.Equal(have, want) {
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

// TestVectors reads the published shard files as unscramble would: each
// parses with the right header and label, and every combination of the
// required number of them rebuilds the published block and the content.
func TestVectors(t *testing.T) {
	f := loadVectors(t)
	if len(f.Vectors) == 0 {
		t.Fatal("there are no shard vectors")
	}
	for _, v := range f.Vectors {
		want := Secret{Kind: Text, Name: v.FileName, Content: v.Content}
		if v.Kind == "file" {
			want.Kind = File
		}
		if need, err := Need(want, v.Required); err != nil || need != len(v.Coefficients) {
			t.Errorf("%s: Need gives %d, %v; the vector has %d coefficients", v.Name, need, err, len(v.Coefficients))
		}
		if !bytes.Equal(v.Coefficients, vectors.TestPad(0, len(v.Coefficients))) {
			t.Errorf("%s: the coefficients aren't the first bytes of the test pad", v.Name)
		}
		if block, err := encode(want); err != nil || !bytes.Equal(block, v.Block) {
			t.Errorf("%s: the block isn't the content laid out as section 10 says: %v", v.Name, err)
		}
		if len(v.Shards) != v.Total {
			t.Fatalf("%s: %d shard files, want %d", v.Name, len(v.Shards), v.Total)
		}
		shards := make([]Shard, len(v.Shards))
		for i, b := range v.Shards {
			s, err := Parse(b)
			if err != nil {
				t.Fatalf("%s: shard %d: %v", v.Name, i+1, err)
			}
			if s.Number != i+1 || s.Required != v.Required || s.Total != v.Total || s.Hardware != v.Hardware ||
				!bytes.Equal(s.Set[:], v.Set) || len(s.Data) != len(v.Block) {
				t.Errorf("%s: shard %d has the wrong header: %+v", v.Name, i+1, s)
			}
			shards[i] = s
		}
		subsets(v.Total, v.Required, func(c []int) {
			xs := make([]byte, len(c))
			ys := make([][]byte, len(c))
			some := make([]Shard, len(c))
			for j, i := range c {
				xs[j] = byte(i + 1)
				ys[j] = shards[i].Data
				some[j] = shards[i]
			}
			block, err := Combine(xs, ys)
			if err != nil || !bytes.Equal(block, v.Block) {
				t.Errorf("%s: shards %v don't rebuild the block: %v", v.Name, c, err)
			}
			got, bad, err := Unscramble(some)
			if err != nil || len(bad) != 0 || got.Kind != want.Kind || got.Name != want.Name || !bytes.Equal(got.Content, want.Content) {
				t.Errorf("%s: shards %v don't unscramble to the content: %v", v.Name, c, err)
			}
		})
	}
}
