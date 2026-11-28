// SPDX-License-Identifier: Apache-2.0

package vectors_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"openxor.com/internal/vectors"
	"openxor.com/mac"
	"openxor.com/message"
)

const about = "openxor test vectors, from appendix A of the openxor white paper. " +
	"Byte strings are lowercase hexadecimal. Keys and pads come from the test pad, " +
	"which is not random and must never be used for real messages."

const testPadText = "The test pad is SHA-256 in counter mode: block i is SHA-256 of the 16 ASCII bytes " +
	"\"openxor test pad\" followed by i as 8 little-endian bytes, and the test pad is block 0, " +
	"then block 1, and so on. A message's pad is the test pad's bytes from its offset to " +
	"offset + 32 + B. A MAC key with key_pad_offset is the 32 test pad bytes that start there."

// counting returns the bytes 0, 1, 2, … n−1.
func counting(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func macVector(t *testing.T, name string, key, msg []byte, at *uint64) vectors.MAC {
	t.Helper()
	tag, err := mac.Sum(msg, key)
	if err != nil {
		t.Fatal(err)
	}
	return vectors.MAC{Name: name, KeyPadOffset: at, Key: key, Message: msg, Tag: tag[:]}
}

func messageVector(t *testing.T, name string, p message.Plain, offset uint64) vectors.Message {
	t.Helper()
	need, err := message.Need(p)
	if err != nil {
		t.Fatal(err)
	}
	pad := vectors.TestPad(offset, need)
	msg, err := message.Seal(p, offset, pad)
	if err != nil {
		t.Fatal(err)
	}
	// The ciphertext is the padded plaintext XOR the encryption bytes.
	padded := make([]byte, need-mac.KeySize)
	subtle.XORBytes(padded, msg[message.HeaderSize:len(msg)-mac.TagSize], pad[mac.KeySize:])
	kind := "text"
	if p.Kind == message.KindFile {
		kind = "file"
	}
	return vectors.Message{
		Name:     name,
		Kind:     kind,
		FileName: p.Name,
		Content:  p.Content,
		Offset:   offset,
		Pad:      pad,
		Padded:   padded,
		Binary:   msg,
		Line:     message.Line(msg),
		Block:    message.Block(msg),
	}
}

// generate computes every vector from its inputs with the mac and message
// packages. testdata/vectors.json must hold exactly what it returns.
func generate(t *testing.T) *vectors.File {
	f := &vectors.File{About: about, TestPad: testPadText}

	for i, in := range []struct {
		name string
		msg  []byte
	}{
		{"empty message", nil},
		{"one zero byte", []byte{0}},
		{"15 bytes: one full block", counting(15)},
		{"16 bytes: a full block and a block of one byte", counting(16)},
		{"35 bytes of text: three blocks", []byte("Hasta la vista, baby. I'll be back.")},
	} {
		at := uint64(32 * i)
		f.MAC = append(f.MAC, macVector(t, in.name, vectors.TestPad(at, mac.KeySize), in.msg, &at))
	}
	ones := bytes.Repeat([]byte{0xff}, mac.KeySize)
	f.MAC = append(f.MAC, macVector(t, "key of all 0xff bytes: r and s are both p, so both become 0 and the tag is 0",
		ones, bytes.Repeat([]byte{0xff}, 16), nil))
	almost := bytes.Repeat([]byte{0xff}, mac.KeySize)
	almost[0], almost[16] = 0xfe, 0xfe
	f.MAC = append(f.MAC, macVector(t, "r and s both p - 1, with three full blocks of 0xff bytes",
		almost, bytes.Repeat([]byte{0xff}, 45), nil))

	text := []byte("Hasta la vista, baby")
	f.Messages = []vectors.Message{
		messageVector(t, "text \"Hasta la vista, baby\" at offset 0",
			message.Plain{Kind: message.KindText, Content: text}, 0),
		messageVector(t, "text \"Hasta la vista, baby\" at offset 0x0123456789b0",
			message.Plain{Kind: message.KindText, Content: text}, 0x0123456789b0),
		messageVector(t, "file notes.txt at offset 64",
			message.Plain{Kind: message.KindFile, Name: "notes.txt", Content: []byte("I'll be back.\n")}, 64),
		messageVector(t, "1,100 bytes of text at offset 128, rounded up with Padme",
			message.Plain{Kind: message.KindText, Content: bytes.Repeat([]byte("Hasta la vista, baby. "), 50)}, 128),
	}
	return f
}

func TestFileMatchesInputs(t *testing.T) {
	want, err := vectors.Encode(generate(t))
	if err != nil {
		t.Fatal(err)
	}
	f, err := vectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	have, err := vectors.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(have, want) {
		return
	}
	t.Error("testdata/vectors.json doesn't match the vectors computed from their inputs. " +
		"If the change is on purpose, join the VECTORS lines below, decode them from base64 " +
		"into testdata/vectors.json, and update appendix A of the white paper.")
	b64 := base64.StdEncoding.EncodeToString(want)
	for i := 0; i < len(b64); i += 4000 {
		t.Logf("VECTORS %s", b64[i:min(i+4000, len(b64))])
	}
}

func TestTestPad(t *testing.T) {
	first := sha256.Sum256(append([]byte("openxor test pad"), 0, 0, 0, 0, 0, 0, 0, 0))
	if got := vectors.TestPad(0, 32); !bytes.Equal(got, first[:]) {
		t.Fatalf("the first block of the test pad is %x, want %x", got, first)
	}
	whole := vectors.TestPad(0, 1000)
	for _, off := range []uint64{0, 1, 16, 31, 32, 33, 500} {
		for _, n := range []int{0, 1, 31, 32, 33, 100} {
			if got := vectors.TestPad(off, n); !bytes.Equal(got, whole[off:off+uint64(n)]) {
				t.Fatalf("TestPad(%d, %d) isn't bytes %d to %d of the test pad", off, n, off, off+uint64(n))
			}
		}
	}
	// A far offset that starts halfway through a block.
	far := uint64(0x0123456789b0)
	block := sha256.Sum256(binary.LittleEndian.AppendUint64([]byte("openxor test pad"), far/32))
	if got := vectors.TestPad(far, 16); !bytes.Equal(got, block[16:]) {
		t.Fatalf("TestPad(%#x, 16) = %x, want %x", far, got, block[16:])
	}
}

func TestHex(t *testing.T) {
	var h vectors.Hex
	if err := h.UnmarshalText([]byte("00ff10")); err != nil || !bytes.Equal(h, []byte{0, 0xff, 0x10}) {
		t.Fatalf("got %x, %v", []byte(h), err)
	}
	for _, bad := range []string{"0", "zz", "0g"} {
		if err := h.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("%q should not decode", bad)
		}
	}
	text, err := vectors.Hex{0xab, 0x01}.MarshalText()
	if err != nil || string(text) != "ab01" {
		t.Fatalf("got %q, %v; want ab01", text, err)
	}
}
