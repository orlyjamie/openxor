// SPDX-License-Identifier: Apache-2.0

package message

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func randomPad(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// seal seals p at offset with fresh random pad bytes and returns the message and the pad.
func seal(t *testing.T, p Plain, offset uint64) ([]byte, []byte) {
	t.Helper()
	need, err := Need(p)
	if err != nil {
		t.Fatal(err)
	}
	pad := randomPad(t, need)
	msg, err := Seal(p, offset, pad)
	if err != nil {
		t.Fatal(err)
	}
	return msg, pad
}

func TestRoundTrip(t *testing.T) {
	plains := []Plain{
		{Kind: KindText, Content: []byte("Hasta la vista, baby")},
		{Kind: KindText, Content: []byte{}},
		{Kind: KindText, Content: bytes.Repeat([]byte("x"), 1000)},
		{Kind: KindFile, Name: "report.pdf", Content: randomPad(t, 4096)},
		{Kind: KindFile, Name: "empty.txt", Content: nil},
		{Kind: KindFile, Name: "résumé – final.docx", Content: []byte("hello")},
	}
	for _, p := range plains {
		msg, pad := seal(t, p, 4096)
		offset, need, err := Inspect(msg)
		if err != nil {
			t.Fatal(err)
		}
		if offset != 4096 || need != len(pad) {
			t.Fatalf("Inspect: offset %d need %d, want 4096 and %d", offset, need, len(pad))
		}
		got, err := Open(msg, pad)
		if err != nil {
			t.Fatalf("%q: %v", p.Name, err)
		}
		if got.Kind != p.Kind || got.Name != p.Name || !bytes.Equal(got.Content, p.Content) {
			t.Fatalf("round trip changed the message: got %+v", got)
		}
	}
}

func TestEveryChangeIsDetected(t *testing.T) {
	msg, pad := seal(t, Plain{Kind: KindText, Content: []byte("Hasta la vista, baby")}, 0)
	for i := range msg {
		for _, bit := range []byte{1, 0x80} {
			changed := bytes.Clone(msg)
			changed[i] ^= bit
			if _, err := Open(changed, pad); err == nil {
				t.Fatalf("change to byte %d (bit %#x) was not detected", i, bit)
			}
		}
	}
	for _, cut := range []int{1, 16, len(msg) - 1} {
		if _, err := Open(msg[:len(msg)-cut], pad); err == nil {
			t.Fatalf("message shortened by %d bytes was accepted", cut)
		}
	}
	other := randomPad(t, len(pad))
	if _, err := Open(msg, other); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong pad: got %v, want ErrAuth", err)
	}
}

func TestPaddedSize(t *testing.T) {
	cases := []struct {
		p    Plain
		want int
	}{
		{Plain{Kind: KindText}, 16},
		{Plain{Kind: KindText, Content: make([]byte, 11)}, 16},
		{Plain{Kind: KindText, Content: make([]byte, 12)}, 32},
		{Plain{Kind: KindText, Content: []byte("Hasta la vista, baby")}, 32},
		{Plain{Kind: KindText, Content: make([]byte, 251)}, 256},
		{Plain{Kind: KindFile, Name: "a", Content: make([]byte, 1000)}, 1024},
	}
	for _, c := range cases {
		got, err := PaddedSize(c.p)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%d bytes of content: padded size %d, want %d", len(c.p.Content), got, c.want)
		}
	}
	// Padmé never shrinks, and never adds more than about 12% for large files.
	for _, n := range []int{300, 1000, 65536, 1_000_000, 123_456_789} {
		inner := 1 + 4 + 1 + 1 + n
		got := roundUp16(padme(inner))
		if got < inner || float64(got) > float64(inner)*1.13+16 {
			t.Fatalf("inner %d: padded to %d", inner, got)
		}
	}
}

func TestTextFitsInAPost(t *testing.T) {
	// The white paper says a 280-character post holds a text message of about 170 characters.
	text := strings.Repeat("a", 170)
	msg, _ := seal(t, Plain{Kind: KindText, Content: []byte(text)}, 1<<40)
	if line := Line(msg); len(line) > 280 {
		t.Fatalf("a 170-character message became a %d-character line", len(line))
	}
}

func TestEncodings(t *testing.T) {
	msg, pad := seal(t, Plain{Kind: KindFile, Name: "x.bin", Content: randomPad(t, 500)}, 16)
	line := Line(msg)
	if !strings.HasPrefix(line, "oxr:") || strings.ContainsAny(line, " \n=+/") {
		t.Fatalf("line is not one URL-safe line: %q", line)
	}
	wrapped := line[:20] + "\n  " + line[20:40] + " " + line[40:]
	for _, text := range []string{line, "  " + line + "\n", wrapped, Block(msg), "\n" + Block(msg)} {
		got, err := Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text[:min(len(text), 40)], err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("Parse returned different bytes")
		}
		if _, err := Open(got, pad); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{
		"", "hello", "oxr:", "oxr:!!!!", "-----BEGIN OPENXOR MESSAGE-----\nAAAA",
		"-----BEGIN OPENXOR MESSAGE-----END OPENXOR MESSAGE-----", // markers overlap; found by fuzzing
	} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("Parse(%q) should fail", bad)
		}
	}
}

func TestOffsets(t *testing.T) {
	p := Plain{Kind: KindText, Content: []byte("hi")}
	need, _ := Need(p)
	for _, off := range []uint64{1, 15, MaxOffset + 1} {
		if _, err := Seal(p, off, randomPad(t, need)); !errors.Is(err, ErrOffset) {
			t.Fatalf("offset %d: got %v, want ErrOffset", off, err)
		}
	}
	msg, pad := seal(t, p, MaxOffset&^15)
	if off, _, err := Inspect(msg); err != nil || off != MaxOffset&^15 {
		t.Fatalf("largest offset: got %d, %v", off, err)
	}
	if _, err := Open(msg, pad); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(p, 0, randomPad(t, need+1)); !errors.Is(err, ErrPad) {
		t.Fatalf("too many pad bytes: got %v, want ErrPad", err)
	}
}

func TestUnsafeNames(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../secret", "a/b", `a\b`, "bad\x00name", "tab\tname", strings.Repeat("n", 256), "\xff"} {
		p := Plain{Kind: KindFile, Name: name, Content: []byte("x")}
		if _, err := Need(p); !errors.Is(err, ErrName) {
			t.Fatalf("name %q: got %v, want ErrName", name, err)
		}
	}
	if _, err := Need(Plain{Kind: KindText, Name: "text has no name", Content: nil}); !errors.Is(err, ErrName) {
		t.Fatalf("text with a name: got %v, want ErrName", err)
	}
}

func TestVersionAndFlags(t *testing.T) {
	msg, pad := seal(t, Plain{Kind: KindText, Content: []byte("hi")}, 0)
	v2 := bytes.Clone(msg)
	v2[0] = 2
	if _, err := Open(v2, pad); !errors.Is(err, ErrVersion) {
		t.Fatalf("version 2: got %v, want ErrVersion", err)
	}
	unknown := bytes.Clone(msg)
	unknown[1] |= 0x80
	if _, err := Open(unknown, pad); !errors.Is(err, ErrFormat) {
		t.Fatalf("unknown flag: got %v, want ErrFormat", err)
	}
}

func FuzzOpen(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0}, []byte{0})
	f.Fuzz(func(t *testing.T, msg, pad []byte) {
		// Must never panic, and must never accept a message without its pad.
		if p, err := Open(msg, pad); err == nil {
			if _, need, err := Inspect(msg); err != nil || need != len(pad) {
				t.Fatalf("opened %+v without matching pad", p)
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add("oxr:AQ")
	f.Add("-----BEGIN OPENXOR MESSAGE-----\nAQ==\n-----END OPENXOR MESSAGE-----")
	f.Add("-----BEGIN OPENXOR MESSAGE-----END OPENXOR MESSAGE-----")
	f.Fuzz(func(t *testing.T, text string) {
		if b, err := Parse(text); err == nil && len(b) == 0 {
			t.Fatal("Parse returned no bytes and no error")
		}
	})
}
