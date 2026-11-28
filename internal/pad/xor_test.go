package pad

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestXORRoundTrip(t *testing.T) {
	msg := []byte("Home safe. Drive is in the drawer.")

	// Test-only key material. Real pads come from hardware randomness.
	key := make([]byte, len(msg))
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	scrambled := make([]byte, len(msg))
	if err := XOR(scrambled, msg, key); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(scrambled, msg) {
		t.Fatal("scrambled output equals the message")
	}

	back := make([]byte, len(msg))
	if err := XOR(back, scrambled, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, msg) {
		t.Fatalf("round trip failed: got %q", back)
	}
}

func TestXORInPlace(t *testing.T) {
	a := []byte{0x00, 0xff, 0x0f}
	b := []byte{0xff, 0xff, 0xf0}
	if err := XOR(a, a, b); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0xff, 0x00, 0xff}; !bytes.Equal(a, want) {
		t.Fatalf("got %x, want %x", a, want)
	}
}

func TestXORLengthMismatch(t *testing.T) {
	err := XOR(make([]byte, 2), []byte{1, 2}, []byte{1})
	if !errors.Is(err, ErrLength) {
		t.Fatalf("want ErrLength, got %v", err)
	}
}
