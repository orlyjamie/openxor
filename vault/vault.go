// SPDX-License-Identifier: Apache-2.0

// Package vault stores openxor pads in a single locked file.
//
// A vault holds one person's containers: for each contact, the pad they send
// with, the pad that contact sends with, and the bookkeeping that makes sure no
// pad byte is ever used twice. Everything except a small header is encrypted
// with a random vault key, which is itself locked with a password or a pickup
// code through Argon2id.
//
// The lock is ordinary, computational encryption. It protects a lost drive
// today, not against an attacker who copies the file and later has a fast
// P = NP method. See sections 6 and 9 of the openxor white paper
// (https://openxor.com/whitepaper).
package vault

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"

	"golang.org/x/crypto/argon2"
)

// ChunkSize is the number of pad bytes in each separately encrypted chunk.
const ChunkSize = 64 << 10

// File layout: header, two table slots, then pad chunks.
const (
	magic         = "OXV1"
	formatVersion = 1
	headerSize    = 512
	slotSize      = 88
	slotA         = 24
	slotB         = slotA + slotSize
	tableSlotSize = 64 << 10
	tableA        = headerSize
	tableB        = headerSize + tableSlotSize
	dataStart     = headerSize + 2*tableSlotSize
	nonceSize     = 12
	tagSize       = 16
	chunkStored   = nonceSize + ChunkSize + tagSize
	keySize       = 32
)

// Settings are the Argon2id settings that turn a password into the key that
// unlocks a vault.
type Settings struct {
	MemoryKiB uint32
	Passes    uint32
	Lanes     uint8
}

// Standard is used for every vault unless it is made with --harder:
// 256 MiB, 3 passes and 4 lanes (white paper section 6.4).
var Standard = Settings{MemoryKiB: 256 << 10, Passes: 3, Lanes: 4}

// Harder uses 1 GiB and 4 passes, for people who accept slower unlocking.
var Harder = Settings{MemoryKiB: 1 << 20, Passes: 4, Lanes: 4}

func (s Settings) valid() bool {
	return s.Lanes >= 1 && s.MemoryKiB >= 8*uint32(s.Lanes) && s.MemoryKiB <= 4<<20 && s.Passes >= 1 && s.Passes <= 16
}

// Flags record where a contact's pads came from.
type Flags uint8

const (
	// HardwareRandom means every pad byte included a hardware randomness source.
	HardwareRandom Flags = 1 << iota
	// SentOverNetwork means the contact's vault travelled over a network, so
	// these pads are not P = NP-proof.
	SentOverNetwork
)

// ErrPassword is returned when the password or pickup code does not unlock the vault.
var ErrPassword = errors.New("vault: wrong password or pickup code")

// ErrFormat is returned for a file that is not an openxor vault of a supported version.
var ErrFormat = errors.New("vault: not an openxor vault, or an unsupported version")

// ErrCorrupt is returned when part of the vault is damaged or has been changed.
var ErrCorrupt = errors.New("vault: the vault file is damaged or has been changed")

// ErrExists is returned when creating a vault where a file already exists.
var ErrExists = errors.New("vault: a file already exists at that path")

// ErrContact is returned for a contact name the vault does not have.
var ErrContact = errors.New("vault: no such contact")

// ErrDuplicate is returned when adding a contact name that is already in the vault.
var ErrDuplicate = errors.New("vault: a contact with that name already exists")

// ErrPadFull is returned when there is not enough unused pad left for a message.
var ErrPadFull = errors.New("vault: not enough unused pad left; make a new pad")

// ErrAlreadyRead is returned when the pad bytes for a message have already been used.
var ErrAlreadyRead = errors.New("vault: that message has already been read; its pad bytes are gone")

// ErrRange is returned for a pad range that is empty, not 16-byte aligned, or outside the pad.
var ErrRange = errors.New("vault: pad range is empty, not 16-byte aligned, or outside the pad")

// ErrTableFull is returned when the vault's bookkeeping no longer fits in its table.
var ErrTableFull = errors.New("vault: too many contacts or read ranges for this vault format")

// ErrSettings is returned for Argon2id settings outside the supported range.
var ErrSettings = errors.New("vault: Argon2id settings out of range")

// ErrInUse is returned when opening a vault that is already open, in another
// program or in this one.
var ErrInUse = errors.New("vault: the vault is already open in another program")

type padInfo struct {
	ID     []byte
	Size   uint64
	Start  int64
	Next   uint64
	Erased [][2]uint64
}

type contact struct {
	Name  string
	ID    []byte
	Flags Flags
	Out   padInfo
	In    padInfo
}

type table struct {
	Contacts []contact
}

// ContactInfo describes one contact in a vault.
type ContactInfo struct {
	Name     string
	Flags    Flags
	SendLeft uint64
	SendSize uint64
	ReadSize uint64
}

// Vault is an open, unlocked vault file. Its methods are safe for concurrent use.
// While it is open, it holds a lock on the file, so that a second program,
// or a second Open in this one, gets ErrInUse instead of using the same pad
// bytes at the same time.
type Vault struct {
	mu     sync.Mutex
	f      *os.File
	id     [16]byte
	key    []byte
	aead   cipher.AEAD
	seq    uint64
	table  table
	end    int64
	pickup bool
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func (v *Vault) keyAAD() []byte {
	return append([]byte("openxor vault key"), v.id[:]...)
}

func (v *Vault) tableAAD(seq uint64) []byte {
	aad := append([]byte("openxor vault table"), v.id[:]...)
	return binary.LittleEndian.AppendUint64(aad, seq)
}

func (v *Vault) chunkAAD(padID []byte, i uint64) []byte {
	aad := append([]byte("openxor pad chunk"), v.id[:]...)
	aad = append(aad, padID...)
	return binary.LittleEndian.AppendUint64(aad, i)
}

// wrapKey locks the vault key under password, returning a key slot.
func (v *Vault) wrapKey(password []byte, s Settings, pickup bool) ([]byte, error) {
	slot := make([]byte, slotSize)
	binary.LittleEndian.PutUint32(slot[0:4], s.MemoryKiB)
	binary.LittleEndian.PutUint32(slot[4:8], s.Passes)
	slot[8] = s.Lanes
	if pickup {
		slot[9] = 1
	}
	if _, err := io.ReadFull(rand.Reader, slot[12:40]); err != nil {
		return nil, err
	}
	kek := argon2.IDKey(password, slot[12:28], s.Passes, s.MemoryKiB, s.Lanes, keySize)
	defer clear(kek)
	g, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	g.Seal(slot[40:40], slot[28:40], v.key, v.keyAAD())
	return slot, nil
}

// unwrapKey tries to unlock a key slot with password.
func (v *Vault) unwrapKey(slot, password []byte) (key []byte, pickup bool, err error) {
	s := Settings{
		MemoryKiB: binary.LittleEndian.Uint32(slot[0:4]),
		Passes:    binary.LittleEndian.Uint32(slot[4:8]),
		Lanes:     slot[8],
	}
	if !s.valid() {
		return nil, false, ErrFormat
	}
	kek := argon2.IDKey(password, slot[12:28], s.Passes, s.MemoryKiB, s.Lanes, keySize)
	defer clear(kek)
	g, err := newGCM(kek)
	if err != nil {
		return nil, false, err
	}
	key, err = g.Open(nil, slot[28:40], slot[40:88], v.keyAAD())
	if err != nil {
		return nil, false, ErrPassword
	}
	return key, slot[9]&1 == 1, nil
}

// Create makes a new, empty vault at path, locked with password. pickup marks
// the password as a pickup code that the recipient must replace with their own.
// It refuses to overwrite an existing file.
func Create(path string, password []byte, s Settings, pickup bool) (*Vault, error) {
	if !s.valid() {
		return nil, ErrSettings
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrExists
		}
		return nil, err
	}
	v := &Vault{f: f, end: dataStart, pickup: pickup}
	ok := false
	defer func() {
		if !ok {
			closeFile(f)
			os.Remove(path)
		}
	}()
	if err := lockFile(f, true); err != nil {
		return nil, err
	}

	if _, err := io.ReadFull(rand.Reader, v.id[:]); err != nil {
		return nil, err
	}
	if v.key, err = random(keySize); err != nil {
		return nil, err
	}
	if v.aead, err = newGCM(v.key); err != nil {
		return nil, err
	}
	slot, err := v.wrapKey(password, s, pickup)
	if err != nil {
		return nil, err
	}

	hdr := make([]byte, headerSize)
	copy(hdr, magic)
	binary.LittleEndian.PutUint16(hdr[4:6], formatVersion)
	copy(hdr[8:24], v.id[:])
	copy(hdr[slotA:], slot)
	copy(hdr[slotB:], slot)
	if _, err := f.WriteAt(hdr, 0); err != nil {
		return nil, err
	}
	if err := f.Truncate(dataStart); err != nil {
		return nil, err
	}
	if err := v.saveTable(); err != nil {
		return nil, err
	}
	ok = true
	return v, nil
}

// Open unlocks the vault at path with password. It returns ErrInUse, before
// trying the password, if the vault is already open.
func Open(path string, password []byte) (*Vault, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	v := &Vault{f: f}
	ok := false
	defer func() {
		if !ok {
			closeFile(f)
		}
	}()
	if err := lockFile(f, true); err != nil {
		return nil, err
	}

	hdr := make([]byte, headerSize)
	if _, err := f.ReadAt(hdr, 0); err != nil {
		return nil, ErrFormat
	}
	if string(hdr[0:4]) != magic || binary.LittleEndian.Uint16(hdr[4:6]) != formatVersion {
		return nil, ErrFormat
	}
	copy(v.id[:], hdr[8:24])

	errResult := ErrFormat
	for i, off := range []int{slotA, slotB} {
		slot := hdr[off : off+slotSize]
		if i == 1 && bytes.Equal(slot, hdr[slotA:slotA+slotSize]) {
			break // same slot, already tried
		}
		key, pickup, err := v.unwrapKey(slot, password)
		if err == nil {
			v.key, v.pickup = key, pickup
			errResult = nil
			break
		}
		if errors.Is(err, ErrPassword) {
			errResult = ErrPassword
		}
	}
	if errResult != nil {
		return nil, errResult
	}
	if v.aead, err = newGCM(v.key); err != nil {
		return nil, err
	}
	if err := v.loadTable(); err != nil {
		return nil, err
	}

	v.end = dataStart
	for _, c := range v.table.Contacts {
		for _, p := range []padInfo{c.Out, c.In} {
			v.end = max(v.end, p.Start+int64(chunks(p.Size))*chunkStored)
		}
	}
	ok = true
	return v, nil
}

// Info is what a vault file's header says without unlocking it.
type Info struct {
	Pickup   bool
	Settings Settings

	// InUse is true if the vault is open, in another program or in this
	// one, so that Open would return ErrInUse.
	InUse bool
}

// Inspect reads a vault's header without unlocking it: whether it is still
// locked with a pickup code, its Argon2id settings, and whether it is open.
func Inspect(path string) (Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()
	hdr := make([]byte, headerSize)
	if _, err := f.ReadAt(hdr, 0); err != nil || string(hdr[0:4]) != magic || binary.LittleEndian.Uint16(hdr[4:6]) != formatVersion {
		return Info{}, ErrFormat
	}
	slot := hdr[slotA : slotA+slotSize]
	s := Settings{
		MemoryKiB: binary.LittleEndian.Uint32(slot[0:4]),
		Passes:    binary.LittleEndian.Uint32(slot[4:8]),
		Lanes:     slot[8],
	}
	if !s.valid() {
		return Info{}, ErrFormat
	}
	inUse := errors.Is(lockFile(f, false), ErrInUse)
	unlockFile(f)
	return Info{Pickup: slot[9]&1 == 1, Settings: s, InUse: inUse}, nil
}

// Close closes the vault file, which releases its lock, and clears the vault
// key from memory.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.f == nil {
		return nil
	}
	clear(v.key)
	err := closeFile(v.f)
	v.f = nil
	return err
}

// closeFile releases f's lock, then closes it.
func closeFile(f *os.File) error {
	unlockFile(f)
	return f.Close()
}

// LockedWithPickupCode reports whether the vault is still locked with a pickup
// code, which its owner should replace with their own password.
func (v *Vault) LockedWithPickupCode() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pickup
}

// ChangePassword locks the vault key under a new password and overwrites the
// old lock, so the previous password or pickup code no longer opens the vault.
func (v *Vault) ChangePassword(password []byte, s Settings) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !s.valid() {
		return ErrSettings
	}
	slot, err := v.wrapKey(password, s, false)
	if err != nil {
		return err
	}
	for _, off := range []int64{slotA, slotB} {
		if _, err := v.f.WriteAt(slot, off); err != nil {
			return err
		}
		if err := v.f.Sync(); err != nil {
			return err
		}
	}
	v.pickup = false
	return nil
}

// saveTable writes the bookkeeping to the older of the two table slots, so a
// crash during the write leaves the previous table intact.
func (v *Vault) saveTable() error {
	plain, err := json.Marshal(v.table)
	if err != nil {
		return err
	}
	defer clear(plain)
	if 24+len(plain)+tagSize > tableSlotSize {
		return ErrTableFull
	}
	seq := v.seq + 1
	buf := make([]byte, 24, 24+len(plain)+tagSize)
	binary.LittleEndian.PutUint64(buf[0:8], seq)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(plain)+tagSize))
	if _, err := io.ReadFull(rand.Reader, buf[12:24]); err != nil {
		return err
	}
	buf = v.aead.Seal(buf, buf[12:24], plain, v.tableAAD(seq))
	off := int64(tableA)
	if seq%2 == 0 {
		off = tableB
	}
	if _, err := v.f.WriteAt(buf, off); err != nil {
		return err
	}
	if err := v.f.Sync(); err != nil {
		return err
	}
	v.seq = seq
	return nil
}

// loadTable reads both table slots and keeps the newest one that decrypts.
func (v *Vault) loadTable() error {
	found := false
	for _, off := range []int64{tableA, tableB} {
		head := make([]byte, 24)
		if _, err := v.f.ReadAt(head, off); err != nil {
			continue
		}
		seq := binary.LittleEndian.Uint64(head[0:8])
		n := int(binary.LittleEndian.Uint32(head[8:12]))
		if n < tagSize || 24+n > tableSlotSize || (found && seq <= v.seq) {
			continue
		}
		ct := make([]byte, n)
		if _, err := v.f.ReadAt(ct, off+24); err != nil {
			continue
		}
		plain, err := v.aead.Open(ct[:0], head[12:24], ct, v.tableAAD(seq))
		if err != nil {
			continue
		}
		var t table
		err = json.Unmarshal(plain, &t)
		clear(plain)
		if err != nil {
			continue
		}
		v.table, v.seq, found = t, seq, true
	}
	if !found {
		return ErrCorrupt
	}
	return nil
}

func chunks(size uint64) uint64 {
	return (size + ChunkSize - 1) / ChunkSize
}

func chunkOffset(p *padInfo, i uint64) int64 {
	return p.Start + int64(i)*chunkStored
}

func (v *Vault) readChunk(p *padInfo, i uint64) ([]byte, error) {
	buf := make([]byte, chunkStored)
	if _, err := v.f.ReadAt(buf, chunkOffset(p, i)); err != nil {
		return nil, ErrCorrupt
	}
	plain, err := v.aead.Open(buf[nonceSize:nonceSize], buf[:nonceSize], buf[nonceSize:], v.chunkAAD(p.ID, i))
	if err != nil {
		return nil, ErrCorrupt
	}
	return plain, nil
}

func (v *Vault) writeChunk(p *padInfo, i uint64, plain []byte) error {
	buf := make([]byte, nonceSize, chunkStored)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return err
	}
	buf = v.aead.Seal(buf, buf[:nonceSize], plain, v.chunkAAD(p.ID, i))
	_, err := v.f.WriteAt(buf, chunkOffset(p, i))
	return err
}

// readRange returns n pad bytes starting at off.
func (v *Vault) readRange(p *padInfo, off uint64, n int) ([]byte, error) {
	out := make([]byte, n)
	done := 0
	for done < n {
		pos := off + uint64(done)
		plain, err := v.readChunk(p, pos/ChunkSize)
		if err != nil {
			clear(out)
			return nil, err
		}
		within := pos % ChunkSize
		done += copy(out[done:], plain[within:])
		clear(plain)
	}
	return out, nil
}

// eraseRange overwrites n pad bytes starting at off with zeros, re-encrypting
// each affected chunk under a fresh nonce, and syncs the file.
func (v *Vault) eraseRange(p *padInfo, off uint64, n int) error {
	end := off + uint64(n)
	for pos := off; pos < end; {
		i := pos / ChunkSize
		stop := min(end, (i+1)*ChunkSize)
		plain, err := v.readChunk(p, i)
		if err != nil {
			return err
		}
		lo := pos % ChunkSize
		hi := lo + (stop - pos)
		clear(plain[lo:hi])
		err = v.writeChunk(p, i, plain)
		clear(plain)
		if err != nil {
			return err
		}
		pos = stop
	}
	return v.f.Sync()
}

var zeroBlock [16]byte

// hasZeroBlock reports whether any 16-byte block of b is all zeros. Erased pad
// bytes are zeros; a genuinely random 16-byte block is zero with probability 2^−128.
func hasZeroBlock(b []byte) bool {
	for len(b) >= 16 {
		if bytes.Equal(b[:16], zeroBlock[:]) {
			return true
		}
		b = b[16:]
	}
	return false
}

func checkRange(size, off uint64, n int) error {
	if n <= 0 || n%16 != 0 || off%16 != 0 || off > size || uint64(n) > size-off {
		return ErrRange
	}
	return nil
}

func overlaps(ranges [][2]uint64, lo, hi uint64) bool {
	for _, r := range ranges {
		if r[0] < hi && lo < r[1] {
			return true
		}
	}
	return false
}

// addRange records [lo, hi) as erased, keeping ranges sorted and merged.
func addRange(ranges [][2]uint64, lo, hi uint64) [][2]uint64 {
	ranges = append(ranges, [2]uint64{lo, hi})
	slices.SortFunc(ranges, func(a, b [2]uint64) int { return cmp.Compare(a[0], b[0]) })
	out := ranges[:1]
	for _, r := range ranges[1:] {
		last := &out[len(out)-1]
		if r[0] <= last[1] {
			last[1] = max(last[1], r[1])
		} else {
			out = append(out, r)
		}
	}
	return out
}

func (v *Vault) find(name string) (*contact, int) {
	for i := range v.table.Contacts {
		if v.table.Contacts[i].Name == name {
			return &v.table.Contacts[i], i
		}
	}
	return nil, -1
}

// Contacts lists the vault's contacts, sorted by name.
func (v *Vault) Contacts() []ContactInfo {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]ContactInfo, 0, len(v.table.Contacts))
	for _, c := range v.table.Contacts {
		out = append(out, ContactInfo{
			Name:     c.Name,
			Flags:    c.Flags,
			SendLeft: c.Out.Size - c.Out.Next,
			SendSize: c.Out.Size,
			ReadSize: c.In.Size,
		})
	}
	slices.SortFunc(out, func(a, b ContactInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// SetFlags replaces a contact's flags.
func (v *Vault) SetFlags(name string, flags Flags) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, _ := v.find(name)
	if c == nil {
		return ErrContact
	}
	c.Flags = flags
	return v.saveTable()
}

// Take reserves the next n unused bytes of the pad used to send to name,
// erases them from the vault and returns them with their offset. The vault
// records the bytes as used before reading them, so they are never handed out
// twice, even after a crash. The caller seals one message with them and must
// clear them afterwards.
func (v *Vault) Take(name string, n int) (uint64, []byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, _ := v.find(name)
	if c == nil {
		return 0, nil, ErrContact
	}
	if n <= 0 || n%16 != 0 {
		return 0, nil, ErrRange
	}
	for {
		off := c.Out.Next
		if off > c.Out.Size || uint64(n) > c.Out.Size-off {
			return 0, nil, ErrPadFull
		}
		c.Out.Next = off + uint64(n)
		if err := v.saveTable(); err != nil {
			c.Out.Next = off
			return 0, nil, err
		}
		pad, err := v.readRange(&c.Out, off, n)
		if err != nil {
			return 0, nil, err
		}
		reused := hasZeroBlock(pad)
		if err := v.eraseRange(&c.Out, off, n); err != nil {
			clear(pad)
			return 0, nil, err
		}
		if reused {
			// These bytes had already been erased, so the bookkeeping must
			// have been rolled back. Never use them; move on to the next range.
			clear(pad)
			continue
		}
		return off, pad, nil
	}
}

// Peek returns the n bytes at off in the pad name sends with, so a message can
// be opened, without erasing them. It returns ErrAlreadyRead if any of the
// bytes have been used. After the message opens, call Erase.
func (v *Vault) Peek(name string, off uint64, n int) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, _ := v.find(name)
	if c == nil {
		return nil, ErrContact
	}
	if err := checkRange(c.In.Size, off, n); err != nil {
		return nil, err
	}
	if overlaps(c.In.Erased, off, off+uint64(n)) {
		return nil, ErrAlreadyRead
	}
	pad, err := v.readRange(&c.In, off, n)
	if err != nil {
		return nil, err
	}
	if hasZeroBlock(pad) {
		clear(pad)
		return nil, ErrAlreadyRead
	}
	return pad, nil
}

// Erase destroys the n bytes at off in the pad name sends with and records them
// as used. Call it once a message has opened successfully, before showing it.
func (v *Vault) Erase(name string, off uint64, n int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, _ := v.find(name)
	if c == nil {
		return ErrContact
	}
	if err := checkRange(c.In.Size, off, n); err != nil {
		return err
	}
	if err := v.eraseRange(&c.In, off, n); err != nil {
		return err
	}
	c.In.Erased = addRange(c.In.Erased, off, off+uint64(n))
	return v.saveTable()
}

// Forget overwrites both of a contact's pads with random bytes and removes the
// contact from the vault.
func (v *Vault) Forget(name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, idx := v.find(name)
	if c == nil {
		return ErrContact
	}
	junk := make([]byte, chunkStored)
	for _, p := range []*padInfo{&c.Out, &c.In} {
		for i := range chunks(p.Size) {
			if _, err := io.ReadFull(rand.Reader, junk); err != nil {
				return err
			}
			if _, err := v.f.WriteAt(junk, chunkOffset(p, i)); err != nil {
				return err
			}
		}
	}
	if err := v.f.Sync(); err != nil {
		return err
	}
	v.table.Contacts = slices.Delete(v.table.Contacts, idx, idx+1)
	return v.saveTable()
}

// MakePair sets up a contact between two vaults. It generates two pads from
// src, aToB bytes for messages a's owner sends and bToA bytes for messages
// b's owner sends, writes identical copies to both vaults, reads them back to
// check they match byte for byte, and records the contact as nameOnA in a and
// nameOnB in b. Sizes must be positive multiples of 16.
//
// If anything fails, including reading src, neither vault records the
// contact, and each file is cut back to the size it had, giving back the
// space the new pads took. It records the contact in b before a, so that a
// stays as it was if b, perhaps a new vault on a drive about to be handed
// over, can't be written.
func MakePair(a, b *Vault, nameOnA, nameOnB string, aToB, bToA uint64, src io.Reader, flags Flags) error {
	if a == b {
		return errors.New("vault: MakePair needs two different vaults")
	}
	if nameOnA == "" || nameOnB == "" {
		return errors.New("vault: contact names must not be empty")
	}
	if aToB == 0 || aToB%16 != 0 || bToA == 0 || bToA%16 != 0 {
		return ErrRange
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, _ := a.find(nameOnA); c != nil {
		return ErrDuplicate
	}
	if c, _ := b.find(nameOnB); c != nil {
		return ErrDuplicate
	}

	ids, err := random(48)
	if err != nil {
		return err
	}
	cid, abID, baID := ids[0:16], ids[16:32], ids[32:48]
	aEnd, bEnd := a.end, b.end
	aSize, err := fileSize(a.f)
	if err != nil {
		return err
	}
	bSize, err := fileSize(b.f)
	if err != nil {
		return err
	}
	alloc := func(v *Vault, id []byte, size uint64) padInfo {
		p := padInfo{ID: id, Size: size, Start: v.end}
		v.end += int64(chunks(size)) * chunkStored
		return p
	}
	abOnA, baOnA := alloc(a, abID, aToB), alloc(a, baID, bToA)
	baOnB, abOnB := alloc(b, baID, bToA), alloc(b, abID, aToB)

	err = fill(a, &abOnA, b, &abOnB, src)
	if err == nil {
		err = fill(b, &baOnB, a, &baOnA, src)
	}
	if err == nil {
		err = a.f.Sync()
	}
	if err == nil {
		err = b.f.Sync()
	}
	if err == nil {
		err = same(a, &abOnA, b, &abOnB)
	}
	if err == nil {
		err = same(a, &baOnA, b, &baOnB)
	}
	undo := func() {
		a.end, b.end = aEnd, bEnd
		// Nothing refers to the pad chunks written so far. Cut each file back
		// to its old size, which removes those written past it. (Any written
		// before it replaced the random bytes left by a contact forgotten
		// before the vault was opened, at the end of the file, which nothing
		// refers to either, so those bytes change but the vault doesn't.) If
		// that fails too, the vault still works: the chunks are never used.
		for _, v := range []struct {
			f    *os.File
			size int64
		}{{a.f, aSize}, {b.f, bSize}} {
			if v.f.Truncate(v.size) == nil {
				v.f.Sync()
			}
		}
	}
	if err != nil {
		undo()
		return err
	}

	a.table.Contacts = append(a.table.Contacts, contact{Name: nameOnA, ID: cid, Flags: flags, Out: abOnA, In: baOnA})
	b.table.Contacts = append(b.table.Contacts, contact{Name: nameOnB, ID: cid, Flags: flags, Out: baOnB, In: abOnB})
	failed := b
	err = b.saveTable()
	if err == nil {
		failed = a
		err = a.saveTable()
	}
	if err != nil {
		// Take the contact out of both again, and save the tables that were
		// being written once more without it, in case a failed write still
		// reached the drive.
		a.table.Contacts = a.table.Contacts[:len(a.table.Contacts)-1]
		b.table.Contacts = b.table.Contacts[:len(b.table.Contacts)-1]
		b.saveTable()
		if failed == a {
			a.saveTable()
		}
		undo()
	}
	return err
}

func fileSize(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// fill writes the same random chunks to pad px in x and pad py in y. It reads
// only as many bytes from src as the pad holds: the part of the last chunk
// past the end of the pad is zeros, and never used.
func fill(x *Vault, px *padInfo, y *Vault, py *padInfo, src io.Reader) error {
	chunk := make([]byte, ChunkSize)
	defer clear(chunk)
	for i := range chunks(px.Size) {
		n := min(ChunkSize, px.Size-i*ChunkSize)
		clear(chunk[n:])
		if _, err := io.ReadFull(src, chunk[:n]); err != nil {
			return err
		}
		if err := x.writeChunk(px, i, chunk); err != nil {
			return err
		}
		if err := y.writeChunk(py, i, chunk); err != nil {
			return err
		}
	}
	return nil
}

// same reads both copies of a pad back and checks they are identical.
func same(x *Vault, px *padInfo, y *Vault, py *padInfo) error {
	for i := range chunks(px.Size) {
		cx, err := x.readChunk(px, i)
		if err != nil {
			return err
		}
		cy, err := y.readChunk(py, i)
		if err != nil {
			clear(cx)
			return err
		}
		equal := bytes.Equal(cx, cy)
		clear(cx)
		clear(cy)
		if !equal {
			return errors.New("vault: the two copies of the pad do not match")
		}
	}
	return nil
}

// Destroy makes the vault at path permanently unreadable without needing its
// password, by overwriting both locked copies of the vault key with random
// bytes and checking they changed. A copy of the file made before this call is
// unaffected, and flash storage may keep old copies of overwritten data.
func Destroy(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, headerSize)
	if _, err := f.ReadAt(hdr, 0); err != nil || string(hdr[0:4]) != magic {
		return ErrFormat
	}
	junk, err := random(2 * slotSize)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(junk, slotA); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	check := make([]byte, 2*slotSize)
	if _, err := f.ReadAt(check, slotA); err != nil {
		return err
	}
	if !bytes.Equal(check, junk) {
		return errors.New("vault: could not confirm the vault key was overwritten")
	}
	return nil
}
