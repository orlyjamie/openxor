// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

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
	// Flip some bits of one stored byte, so it always differs from before.
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, c.Out.Start+100); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x55
	if _, err := f.WriteAt(b, c.Out.Start+100); err != nil {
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

func TestOpenTwice(t *testing.T) {
	p := newPair(t, 64, 64)
	// Both vaults are open: Jamie's, and Sam's, which was just created.
	for _, path := range []string{p.pathA, p.pathB} {
		if _, err := Open(path, []byte(jamiePassword)); !errors.Is(err, ErrInUse) {
			t.Errorf("%s: opening it a second time: got %v, want ErrInUse", filepath.Base(path), err)
		}
		if info, err := Inspect(path); err != nil || !info.InUse {
			t.Errorf("%s: Inspect while it is open: %+v, %v", filepath.Base(path), info, err)
		}
	}

	// Once closed, it opens again straight away, and Inspect doesn't keep it locked.
	p.a.Close()
	if info, err := Inspect(p.pathA); err != nil || info.InUse {
		t.Fatalf("Inspect after closing: %+v, %v", info, err)
	}
	a, err := Open(p.pathA, []byte(jamiePassword))
	if err != nil {
		t.Fatalf("opening again after closing: %v", err)
	}
	defer a.Close()

	// The emergency wipe never waits for the lock: it works on an open vault.
	if err := Destroy(p.pathA); err != nil {
		t.Fatalf("Destroy while the vault is open: %v", err)
	}
}

// TestHoldOpen isn't a test on its own. TestOpenInAnotherProgram runs this
// test program a second time with OPENXOR_TEST_HOLD set to a vault, which it
// keeps open until its input ends.
func TestHoldOpen(t *testing.T) {
	path := os.Getenv("OPENXOR_TEST_HOLD")
	if path == "" {
		t.Skip("runs only as the second program of TestOpenInAnotherProgram")
	}
	v, err := Open(path, []byte(jamiePassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	fmt.Println("open")
	io.Copy(io.Discard, os.Stdin)
}

func TestOpenInAnotherProgram(t *testing.T) {
	p := newPair(t, 64, 64)
	p.a.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHoldOpen$")
	cmd.Env = append(os.Environ(), "OPENXOR_TEST_HOLD="+p.pathA)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The second program says "open" once it has the vault open.
	var said bytes.Buffer
	opened := false
	for sc := bufio.NewScanner(out); !opened && sc.Scan(); {
		opened = sc.Text() == "open"
		fmt.Fprintln(&said, sc.Text())
	}
	if opened {
		if _, err := Open(p.pathA, []byte(jamiePassword)); !errors.Is(err, ErrInUse) {
			t.Errorf("opening a vault another program has open: got %v, want ErrInUse", err)
		}
		if info, err := Inspect(p.pathA); err != nil || !info.InUse {
			t.Errorf("Inspect while another program has it open: %+v, %v", info, err)
		}
	}
	hold.Close()
	if err := cmd.Wait(); err != nil || !opened {
		t.Fatalf("the second program: %v\n%s%s", err, said.String(), errOut.String())
	}
	a, err := Open(p.pathA, []byte(jamiePassword))
	if err != nil {
		t.Fatalf("opening after the other program closed it: %v", err)
	}
	a.Close()
}

// A MakePair that fails leaves both vaults as they were, file sizes included,
// and a pair can be made with them afterwards.
func TestMakePairFails(t *testing.T) {
	p := newPair(t, 4096, 4096)
	alex, err := Create(filepath.Join(t.TempDir(), "alex.oxv"), []byte("alex"), testSettings, true)
	if err != nil {
		t.Fatal(err)
	}
	defer alex.Close()
	sizes := func() (int64, int64) {
		t.Helper()
		sa, err := p.a.f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		sx, err := alex.f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return sa.Size(), sx.Size()
	}
	sizeA, sizeAlex := sizes()

	// The randomness breaks down after one chunk and a bit.
	broken := io.MultiReader(io.LimitReader(rand.Reader, ChunkSize+16), iotest.ErrReader(errors.New("the randomness broke down")))
	if err := MakePair(p.a, alex, "alex", "jamie", 4*ChunkSize, 4*ChunkSize, broken, 0); err == nil {
		t.Fatal("MakePair succeeded with broken randomness")
	}
	if a, x := sizes(); a != sizeA || x != sizeAlex {
		t.Errorf("file sizes after a failed MakePair: %d and %d, want %d and %d", a, x, sizeA, sizeAlex)
	}
	if got := p.a.Contacts(); len(got) != 1 || got[0].Name != "sam" {
		t.Errorf("Jamie's contacts after a failed MakePair: %+v", got)
	}
	if got := alex.Contacts(); len(got) != 0 {
		t.Errorf("Alex's contacts after a failed MakePair: %+v", got)
	}

	a := reopen(t, p.a, p.pathA, jamiePassword)
	if got := a.Contacts(); len(got) != 1 || got[0].Name != "sam" {
		t.Fatalf("Jamie's contacts after reopening: %+v", got)
	}
	if err := MakePair(a, alex, "alex", "jamie", 4096, 4096, rand.Reader, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := receive(alex, "jamie", send(t, a, "alex", "I'll be back")); err != nil || got != "I'll be back" {
		t.Fatalf("Alex: %q, %v", got, err)
	}
}

// A MakePair that fails while recording the contact, here because one vault
// has no room left in its table for another long name, records it in neither
// vault, not even in Sam's, which is saved first, and gives back the space the
// new pads took.
func TestMakePairTableFull(t *testing.T) {
	long := strings.Repeat("x", 4000)
	for _, fullVault := range []string{"jamie", "sam"} {
		p := newPair(t, 16, 16)
		size := func(v *Vault) int64 {
			t.Helper()
			st, err := v.f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			return st.Size()
		}
		var sizeA, sizeB int64
		var contactsA, contactsB int
		var err error
		for i := 0; err == nil && i < 100; i++ {
			nameOnA, nameOnB := fmt.Sprintf("a%d", i), fmt.Sprintf("b%d", i)
			if fullVault == "jamie" {
				nameOnA = long + nameOnA
			} else {
				nameOnB = long + nameOnB
			}
			sizeA, sizeB = size(p.a), size(p.b)
			contactsA, contactsB = len(p.a.Contacts()), len(p.b.Contacts())
			err = MakePair(p.a, p.b, nameOnA, nameOnB, 16, 16, rand.Reader, 0)
		}
		if !errors.Is(err, ErrTableFull) {
			t.Fatalf("%s's table full: got %v, want ErrTableFull", fullVault, err)
		}
		if a, b := size(p.a), size(p.b); a != sizeA || b != sizeB {
			t.Errorf("%s's table full: file sizes %d and %d, want %d and %d", fullVault, a, b, sizeA, sizeB)
		}
		if a, b := len(p.a.Contacts()), len(p.b.Contacts()); a != contactsA || b != contactsB {
			t.Errorf("%s's table full: %d and %d contacts, want %d and %d", fullVault, a, b, contactsA, contactsB)
		}

		// Opened again, both vaults still have only the contacts made before.
		a := reopen(t, p.a, p.pathA, jamiePassword)
		b := reopen(t, p.b, p.pathB, pickupCode)
		if na, nb := len(a.Contacts()), len(b.Contacts()); na != contactsA || nb != contactsB {
			t.Errorf("%s's table full: after reopening, %d and %d contacts, want %d and %d", fullVault, na, nb, contactsA, contactsB)
		}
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
