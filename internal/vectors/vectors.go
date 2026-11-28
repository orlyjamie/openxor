// SPDX-License-Identifier: Apache-2.0

// Package vectors holds openxor's published test vectors (white paper
// appendix A) and the test pad they are made from.
//
// The vectors are in testdata/vectors.json. The file is built into the
// program, so that openxor selftest can check them on any computer. The tests
// in the mac and message packages assert them, and scripts/check_vectors.py
// checks them again with a second implementation written from the white paper
// alone.
//
// The vectors are computed from their inputs by TestFileMatchesInputs in this
// package. If the mac or message format changes on purpose, that test fails
// and prints the new file, base64-encoded, on log lines that start with
// VECTORS; decode it into testdata/vectors.json and update appendix A.
package vectors

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
)

//go:embed testdata/vectors.json
var raw []byte

// testPadLabel is hashed with a block number to make each block of the test pad.
const testPadLabel = "openxor test pad"

// Hex is a byte string, written in JSON as lowercase hexadecimal.
type Hex []byte

// MarshalText writes h as lowercase hexadecimal.
func (h Hex) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h)), nil
}

// UnmarshalText reads hexadecimal into h.
func (h *Hex) UnmarshalText(text []byte) error {
	b := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(b, text); err != nil {
		return err
	}
	*h = b
	return nil
}

// File is the whole set of vectors.
type File struct {
	About    string    `json:"about"`
	TestPad  string    `json:"test_pad"`
	MAC      []MAC     `json:"mac"`
	Messages []Message `json:"message"`
}

// MAC is one test of the one-time MAC (white paper section 4.2): Tag is the
// tag of Message under Key. If KeyPadOffset is set, Key is the 32 bytes of the
// test pad that start there.
type MAC struct {
	Name         string  `json:"name"`
	KeyPadOffset *uint64 `json:"key_pad_offset,omitempty"`
	Key          Hex     `json:"key"`
	Message      Hex     `json:"message"`
	Tag          Hex     `json:"tag"`
}

// Message is one test of the message format (white paper section 7). Kind is
// "text" or "file". Pad is the test pad's bytes from Offset, as many as the
// message needs: the MAC key, then the encryption bytes. Padded is the padded
// plaintext, Binary is what sealing gives, and Line and Block are its two text
// forms.
type Message struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	FileName string `json:"file_name,omitempty"`
	Content  Hex    `json:"content"`
	Offset   uint64 `json:"offset"`
	Pad      Hex    `json:"pad"`
	Padded   Hex    `json:"padded_plaintext"`
	Binary   Hex    `json:"message"`
	Line     string `json:"line"`
	Block    string `json:"block"`
}

// Load returns the published vectors. Each call returns a new copy.
func Load() (*File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

// Encode writes f in the layout of testdata/vectors.json: indented with two
// spaces, with a final newline.
func Encode(f *File) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// TestPad returns n bytes of the test pad, starting at offset. The test pad is
// SHA-256 in counter mode: block i is SHA-256 of "openxor test pad" followed by
// i as 8 little-endian bytes, and the pad is block 0, then block 1, and so on.
// It is not random, and is only for tests.
func TestPad(offset uint64, n int) []byte {
	in := make([]byte, len(testPadLabel)+8)
	copy(in, testPadLabel)
	skip := int(offset % sha256.Size)
	out := make([]byte, 0, skip+n+sha256.Size)
	for i := offset / sha256.Size; len(out) < skip+n; i++ {
		binary.LittleEndian.PutUint64(in[len(testPadLabel):], i)
		sum := sha256.Sum256(in)
		out = append(out, sum[:]...)
	}
	return out[skip : skip+n]
}
