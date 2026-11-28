// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"openxor.com/message"
)

// Small Argon2id settings so the tests run quickly; TestStandardSettings covers the real ones.
var testSettings = Settings{MemoryKiB: 64, Passes: 1, Lanes: 1}

const (
	jamiePassword = "correct horse battery staple"
	pickupCode    = "maple orbit river 42"
)

type pair struct {
	a, b         *Vault
	pathA, pathB string
}

// newPair makes Jamie's vault (a) and Sam's vault (b, locked with a pickup code)
// and sets up a contact between them.
func newPair(t *testing.T, aToB, bToA uint64) pair {
	t.Helper()
	dir := t.TempDir()
	p := pair{pathA: filepath.Join(dir, "jamie.oxv"), pathB: filepath.Join(dir, "sam.oxv")}
	var err error
	if p.a, err = Create(p.pathA, []byte(jamiePassword), testSettings, false); err != nil {
		t.Fatal(err)
	}
	if p.b, err = Create(p.pathB, []byte(pickupCode), testSettings, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.a.Close(); p.b.Close() })
	if err := MakePair(p.a, p.b, "sam", "jamie", aToB, bToA, rand.Reader, HardwareRandom); err != nil {
		t.Fatal(err)
	}
	return p
}

func reopen(t *testing.T, v *Vault, path, password string) *Vault {
	t.Helper()
	v.Close()
	nv, err := Open(path, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nv.Close() })
	return nv
}

// send seals text from a to the contact name using the vault, as openxor send will.
func send(t *testing.T, v *Vault, name, text string) []byte {
	t.Helper()
	p := message.Plain{Kind: message.KindText, Content: []byte(text)}
	need, err := message.Need(p)
	if err != nil {
		t.Fatal(err)
	}
	off, pad, err := v.Take(name, need)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pad)
	msg, err := message.Seal(p, off, pad)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// receive opens msg from the contact name, as openxor receive will.
func receive(v *Vault, name string, msg []byte) (string, error) {
	off, need, err := message.Inspect(msg)
	if err != nil {
		return "", err
	}
	pad, err := v.Peek(name, off, need)
	if err != nil {
		return "", err
	}
	defer clear(pad)
	p, err := message.Open(msg, pad)
	if err != nil {
		return "", err
	}
	if err := v.Erase(name, off, need); err != nil {
		return "", err
	}
	return string(p.Content), nil
}

func TestSendAndRead(t *testing.T) {
	p := newPair(t, 4096, 4096)
	msg := send(t, p.a, "sam", "Hasta la vista, baby")
	got, err := receive(p.b, "jamie", msg)
	if err != nil {
		t.Fatal(err)
	}
	if got != "Hasta la vista, baby" {
		t.Fatalf("got %q", got)
	}
	reply := send(t, p.b, "jamie", "I'll be back")
	if got, err := receive(p.a, "sam", reply); err != nil || got != "I'll be back" {
		t.Fatalf("reply: %q, %v", got, err)
	}
}

func TestReadOnce(t *testing.T) {
	p := newPair(t, 4096, 4096)
	msg := send(t, p.a, "sam", "Hasta la vista, baby")
	if _, err := receive(p.b, "jamie", msg); err != nil {
		t.Fatal(err)
	}
	if _, err := receive(p.b, "jamie", msg); !errors.Is(err, ErrAlreadyRead) {
		t.Fatalf("second read: got %v, want ErrAlreadyRead", err)
	}
	b := reopen(t, p.b, p.pathB, pickupCode)
	if _, err := receive(b, "jamie", msg); !errors.Is(err, ErrAlreadyRead) {
		t.Fatalf("read after reopening: got %v, want ErrAlreadyRead", err)
	}
}

func TestSentBytesAreErased(t *testing.T) {
	p := newPair(t, 4096, 4096)
	off, pad, err := p.a.Take("sam", 64)
	if err != nil {
		t.Fatal(err)
	}
	if hasZeroBlock(pad) {
		t.Fatal("fresh pad bytes contained an all-zero block")
	}
	c, _ := p.a.find("sam")
	left, err := p.a.readRange(&c.Out, off, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, make([]byte, 64)) {
		t.Fatal("sent pad bytes are still in the vault")
	}
	same, err := p.b.Peek("jamie", off, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(same, pad) {
		t.Fatal("the two vaults hold different pad bytes")
	}
}

func TestNeverReuse(t *testing.T) {
	p := newPair(t, 4096, 4096)
	seen := map[uint64]bool{}
	for range 5 {
		off, _, err := p.a.Take("sam", 48)
		if err != nil {
			t.Fatal(err)
		}
		if seen[off] {
			t.Fatalf("offset %d handed out twice", off)
		}
		seen[off] = true
	}
	a := reopen(t, p.a, p.pathA, jamiePassword)
	off, _, err := a.Take("sam", 48)
	if err != nil {
		t.Fatal(err)
	}
	if off != 5*48 {
		t.Fatalf("after reopening, next offset is %d, want %d", off, 5*48)
	}
}

func TestOutOfOrder(t *testing.T) {
	p := newPair(t, 4096, 4096)
	m1 := send(t, p.a, "sam", "one")
	m2 := send(t, p.a, "sam", "two")
	m3 := send(t, p.a, "sam", "three")
	for _, c := range []struct {
		msg  []byte
		want string
	}{{m3, "three"}, {m1, "one"}, {m2, "two"}} {
		got, err := receive(p.b, "jamie", c.msg)
		if err != nil || got != c.want {
			t.Fatalf("got %q, %v; want %q", got, err, c.want)
		}
	}
}

func TestAcrossChunks(t *testing.T) {
	p := newPair(t, 3*ChunkSize, 64)
	first, _, _ := p.a.Take("sam", ChunkSize-32)
	off, pad, err := p.a.Take("sam", 70000)
	if err != nil {
		t.Fatal(err)
	}
	if first != 0 || off != ChunkSize-32 {
		t.Fatalf("offsets %d and %d", first, off)
	}
	got, err := p.b.Peek("jamie", off, 70000)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pad) {
		t.Fatal("bytes that span a chunk boundary differ between the vaults")
	}
}

func TestPadFull(t *testing.T) {
	p := newPair(t, 96, 96)
	if _, _, err := p.a.Take("sam", 64); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.a.Take("sam", 48); !errors.Is(err, ErrPadFull) {
		t.Fatalf("got %v, want ErrPadFull", err)
	}
	if _, _, err := p.a.Take("sam", 32); err != nil {
		t.Fatalf("the last 32 bytes should still be usable: %v", err)
	}
	if left := p.a.Contacts()[0].SendLeft; left != 0 {
		t.Fatalf("SendLeft = %d, want 0", left)
	}
}

func TestPasswords(t *testing.T) {
	p := newPair(t, 64, 64)
	p.a.Close()
	if _, err := Open(p.pathA, []byte("wrong")); !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: got %v, want ErrPassword", err)
	}
	if !p.b.LockedWithPickupCode() {
		t.Fatal("Sam's vault should still be locked with the pickup code")
	}
	if err := p.b.ChangePassword([]byte("sam's own password"), testSettings); err != nil {
		t.Fatal(err)
	}
	p.b.Close()
	if _, err := Open(p.pathB, []byte(pickupCode)); !errors.Is(err, ErrPassword) {
		t.Fatalf("old pickup code: got %v, want ErrPassword", err)
	}
	b, err := Open(p.pathB, []byte("sam's own password"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.LockedWithPickupCode() {
		t.Fatal("the pickup code flag should be cleared")
	}
	if len(b.Contacts()) != 1 {
		t.Fatal("contacts lost after changing the password")
	}
}

func TestInspect(t *testing.T) {
	p := newPair(t, 64, 64)
	ia, err := Inspect(p.pathA)
	if err != nil || ia.Pickup || ia.Settings != testSettings {
		t.Fatalf("Jamie's vault: %+v, %v", ia, err)
	}
	ib, err := Inspect(p.pathB)
	if err != nil || !ib.Pickup {
		t.Fatalf("Sam's vault should report a pickup code: %+v, %v", ib, err)
	}
}

func TestTamperedChunk(t *testing.T) {
	p := newPair(t, 4096, 4096)
	c, _ := p.a.find("sam")
	f, err := os.OpenFile(p.pathA, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0x55}, c.Out.Start+100); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, _, err := p.a.Take("sam", 48); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
}

// If the newest table is damaged, Open falls back to the older one, whose
// record of used bytes is out of date. Take must still never reuse bytes.
func TestDamagedTableNeverReusesBytes(t *testing.T) {
	p := newPair(t, 4096, 4096)
	if _, _, err := p.a.Take("sam", 48); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.a.Take("sam", 48); err != nil {
		t.Fatal(err)
	}
	newest := int64(tableA)
	if p.a.seq%2 == 0 {
		newest = tableB
	}
	p.a.Close()
	f, err := os.OpenFile(p.pathA, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xAA}, 64), newest+30); err != nil {
		t.Fatal(err)
	}
	f.Close()

	a, err := Open(p.pathA, []byte(jamiePassword))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	off, _, err := a.Take("sam", 48)
	if err != nil {
		t.Fatal(err)
	}
	if off != 96 {
		t.Fatalf("Take returned offset %d; bytes at 48 were already used, so it must skip to 96", off)
	}
}

func TestDestroy(t *testing.T) {
	p := newPair(t, 64, 64)
	p.a.Close()
	if err := Destroy(p.pathA); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p.pathA, []byte(jamiePassword)); err == nil {
		t.Fatal("vault still opens after Destroy")
	}
}

func TestForgetAndMultipleContacts(t *testing.T) {
	p := newPair(t, 4096, 4096)
	alexPath := filepath.Join(t.TempDir(), "alex.oxv")
	alex, err := Create(alexPath, []byte("alex"), testSettings, true)
	if err != nil {
		t.Fatal(err)
	}
	defer alex.Close()
	if err := MakePair(p.a, alex, "alex", "jamie", 4096, 4096, rand.Reader, 0); err != nil {
		t.Fatal(err)
	}
	if err := MakePair(p.a, alex, "alex", "jamie", 64, 64, rand.Reader, 0); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate contact: got %v, want ErrDuplicate", err)
	}
	if got := p.a.Contacts(); len(got) != 2 || got[0].Name != "alex" || got[1].Name != "sam" {
		t.Fatalf("contacts: %+v", got)
	}
	msg := send(t, p.a, "alex", "come with me if you want to live")
	if _, err := receive(p.b, "jamie", msg); err == nil {
		t.Fatal("Sam opened a message meant for Alex")
	}
	if got, err := receive(alex, "jamie", msg); err != nil || got != "come with me if you want to live" {
		t.Fatalf("Alex: %q, %v", got, err)
	}

	if err := p.a.Forget("alex"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.a.Take("alex", 48); !errors.Is(err, ErrContact) {
		t.Fatalf("after Forget: got %v, want ErrContact", err)
	}
	a := reopen(t, p.a, p.pathA, jamiePassword)
	if got := a.Contacts(); len(got) != 1 || got[0].Name != "sam" {
		t.Fatalf("after Forget and reopen: %+v", got)
	}
}

func TestCreateRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.oxv")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(path, []byte("pw"), testSettings, false); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("existing file was changed")
	}
}

func TestNotAVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, []byte("pw")); !errors.Is(err, ErrFormat) {
		t.Fatalf("got %v, want ErrFormat", err)
	}
	if err := Destroy(path); !errors.Is(err, ErrFormat) {
		t.Fatalf("Destroy on a non-vault: got %v, want ErrFormat", err)
	}
}

func TestAddRange(t *testing.T) {
	var r [][2]uint64
	r = addRange(r, 32, 48)
	r = addRange(r, 0, 16)
	r = addRange(r, 16, 32)
	r = addRange(r, 96, 128)
	want := [][2]uint64{{0, 48}, {96, 128}}
	if len(r) != len(want) || r[0] != want[0] || r[1] != want[1] {
		t.Fatalf("got %v, want %v", r, want)
	}
	if !overlaps(r, 40, 56) || overlaps(r, 48, 96) {
		t.Fatal("overlaps is wrong")
	}
}

func TestStandardSettings(t *testing.T) {
	if testing.Short() {
		t.Skip("uses 256 MiB and about a second per unlock")
	}
	path := filepath.Join(t.TempDir(), "standard.oxv")
	v, err := Create(path, []byte(jamiePassword), Standard, false)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	v, err = Open(path, []byte(jamiePassword))
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
}
