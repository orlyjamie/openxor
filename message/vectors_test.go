// SPDX-License-Identifier: Apache-2.0

package message

import (
	"bytes"
	"crypto/subtle"
	"testing"

	"openxor.com/internal/vectors"
	"openxor.com/mac"
)

// TestVectors checks the published message test vectors (white paper
// appendix A): sealing, both text forms, reading them back, and opening.
func TestVectors(t *testing.T) {
	f, err := vectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Messages) == 0 {
		t.Fatal("there are no message test vectors")
	}
	for _, v := range f.Messages {
		p := Plain{Kind: KindText, Content: v.Content}
		switch v.Kind {
		case "text":
		case "file":
			p = Plain{Kind: KindFile, Name: v.FileName, Content: v.Content}
		default:
			t.Fatalf("%s: unknown kind %q", v.Name, v.Kind)
		}

		need, err := Need(p)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if need != len(v.Pad) {
			t.Errorf("%s: needs %d pad bytes, but the vector has %d", v.Name, need, len(v.Pad))
		}
		if !bytes.Equal(v.Pad, vectors.TestPad(v.Offset, len(v.Pad))) {
			t.Errorf("%s: the pad isn't the test pad's bytes at offset %d", v.Name, v.Offset)
		}
		if size, _ := PaddedSize(p); size != len(v.Padded) {
			t.Errorf("%s: padded size %d, want %d", v.Name, size, len(v.Padded))
		}

		msg, err := Seal(p, v.Offset, v.Pad)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if !bytes.Equal(msg, v.Binary) {
			t.Errorf("%s: sealed\n%x\nwant\n%x", v.Name, msg, []byte(v.Binary))
		}
		if got := Line(msg); got != v.Line {
			t.Errorf("%s: line\n%s\nwant\n%s", v.Name, got, v.Line)
		}
		if got := Block(msg); got != v.Block {
			t.Errorf("%s: block\n%s\nwant\n%s", v.Name, got, v.Block)
		}

		// The ciphertext is the published padded plaintext XOR the encryption bytes.
		if len(v.Binary) == Overhead+len(v.Padded) && len(v.Pad) == mac.KeySize+len(v.Padded) {
			ct := make([]byte, len(v.Padded))
			subtle.XORBytes(ct, v.Padded, v.Pad[mac.KeySize:])
			if !bytes.Equal(ct, v.Binary[HeaderSize:HeaderSize+len(ct)]) {
				t.Errorf("%s: the ciphertext isn't the padded plaintext XOR the encryption bytes", v.Name)
			}
		} else {
			t.Errorf("%s: the message, pad and padded plaintext lengths don't fit together", v.Name)
		}

		for _, text := range []string{v.Line, v.Block} {
			got, err := Parse(text)
			if err != nil || !bytes.Equal(got, v.Binary) {
				t.Errorf("%s: Parse(%.20q…) gave %x, %v", v.Name, text, got, err)
			}
		}
		offset, n, err := Inspect(v.Binary)
		if err != nil || offset != v.Offset || n != len(v.Pad) {
			t.Errorf("%s: Inspect gave offset %d and %d pad bytes, %v; want %d and %d", v.Name, offset, n, err, v.Offset, len(v.Pad))
		}
		got, err := Open(v.Binary, v.Pad)
		if err != nil {
			t.Errorf("%s: Open: %v", v.Name, err)
			continue
		}
		if got.Kind != p.Kind || got.Name != p.Name || !bytes.Equal(got.Content, p.Content) {
			t.Errorf("%s: Open gave %+v", v.Name, got)
		}
	}
}
