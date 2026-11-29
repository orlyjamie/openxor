// SPDX-License-Identifier: Apache-2.0

// Package shard scrambles a file, a folder or a typed secret into shards to
// keep in different places. Any k of the n shards rebuild it, and any k − 1
// reveal nothing about it, however much computing power is used on them,
// provided the random bytes Scramble is given are truly unpredictable. Bytes
// from a deterministic generator, such as the operating system's, are only as
// strong as that generator (white paper section 5), so openxor makes them
// from hardware randomness, as it makes pads.
//
// It uses threshold secret sharing (Shamir 1979) over GF(2^8). Every byte is
// shared on its own with a fresh random polynomial of degree k − 1 whose
// constant term is that byte, and shard number i holds the polynomial's value
// at x = i. So n is at most 255, and k is at least 2: with k = 1 every shard
// would be a plain copy. The same arithmetic is used for every k and n,
// including the default of two shards with both required. The GF(2^8)
// arithmetic runs in constant time: no branch or table lookup depends on a
// secret byte.
//
// This is shard format 3. Nobody outside the project has reviewed it yet.
//
// # What is shared
//
// Scramble does not share the bare file. It shares a block that also holds
// the kind and the original name, so neither is visible in a shard, and a
// naming key and a check pad for each of the n shards:
//
//	offset    size  field
//	0         1     kind: 1 file, 2 folder (packed as a tar archive), 3 typed text
//	1         1     length m of the name, 0 for typed text
//	2         m     the original file or folder name, UTF-8
//	2+m       8     exact length c of the content, little-endian
//	10+m      c     the content
//	10+m+c          zero bytes, up to L−48n
//	L−48n     32n   naming keys K_1 … K_n, 32 bytes each
//	L−16n     16n   check pads s_1 … s_n, 16 bytes each, top bit cleared
//
// The block's length L is the length of its fields rounded up with Padmé
// (Nikitin et al. 2019), then to a multiple of 16, and is at least 4096 bytes.
// So a shard's size shows only roughly how big the content is. Every typed
// secret of at most 4,086 − 48n bytes, 3,990 with two shards, such as a
// recovery phrase or a password, gives shards of exactly the same size; for a
// file, its name counts too. From 86 shards on, even an empty secret needs a
// longer block (white paper section 4.4).
//
// Scramble reads Need random bytes: the naming keys, then the check pads,
// then k − 1 sharing coefficients for each byte of the block (see Split),
// then last each shard's own key.
//
// # Shard files
//
// Each shard file has a readable header, the shard bytes, three 16-byte
// values that check them, and a checksum, 113 + L bytes in all:
//
//	offset    size  field
//	0         4     magic "OXS1"
//	4         1     format version, 3
//	5         1     flags: bit 0 set if the shards were made from hardware
//	                randomness; the other bits are 0
//	6         1     k: how many shards rebuild the secret
//	7         1     n: how many shards were made
//	8         1     this shard's number j, 1 to n
//	9         16    set ID: random, the same in every shard of one scramble
//	25        8     L, little-endian
//	33        L     the shard bytes
//	33+L      16    own key r_j: random, top bit cleared, in this file only
//	49+L      16    own check τ_j: the one-time MAC of the header followed by
//	                the block without its check pads, under r_j and s_j
//	65+L      16    naming check σ_j: the one-time MAC of the file's first
//	                65 + L bytes, under K_j
//	81+L      32    checksum: SHA-256 of everything before it
//
// Format versions 1 and 2, from before openxor's first release, are not
// read. Version 2 kept a SHA-256 fingerprint inside the block instead of
// these checks. The fingerprint had no secret in it, so it didn't stop people
// holding shards from changing what they rebuild (white paper section 10).
//
// # How shards are checked
//
// Unscramble accepts a rebuilt block only if every shard file given confirms
// it with its own key: its own check must be the MAC of its header and the
// rebuilt block without its check pads, under its own key and its check pad
// in the rebuilt block. A shard file on its own can't tell whether a block is
// right, and nobody else holds its own key. So if at least one of the files
// given reached you without anyone else reading its last 80 bytes, such as a
// shard you kept yourself, the people holding the others can get a different
// file or label accepted only with a tiny chance, which section 4.4 of the
// white paper bounds. Without such a file, nothing protects the rebuilt file.
// One made-up or changed shard can be enough to make Unscramble refuse: it
// never guesses which shard is bad.
//
// After accepting a block, Unscramble names every file whose naming check
// fails under its naming key in that block, though it confirmed the block. If
// at least one of the files given reached you unread, as above, such a file
// isn't exactly as Scramble made it, except with a tiny chance (white paper
// section 4.4, Theorems 1 and 2).
//
// The checksum catches accidental damage, such as a failing drive. It does
// not stop deliberate changes, because anyone can compute it again.
// Unscramble refuses damaged files unless told to leave them out.
//
// The own keys, own checks and naming checks must never be shown or logged.
// A Shard keeps them where fmt can't print them, and prints only its header
// fields. Unscramble never returns them or any rebuilt block.
//
// # The hardware randomness label
//
// The flags byte records what the caller of Scramble said about the
// randomness (Randomness.Hardware): Scramble can't tell hardware randomness
// from any other. Each shard's own check covers its header, so a changed
// label is refused like any other change, if one of the files given reached
// you unread. The label still says only what Scramble was told.
//
// See sections 4.3, 4.4 and 10 and appendix A of the openxor white paper
// (https://openxor.com/whitepaper).
package shard

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"unicode"
	"unicode/utf8"

	"openxor.com/mac"
)

// MaxShards is the most shards one scramble can make. Shard numbers are the
// non-zero elements of GF(2^8).
const MaxShards = 255

// MaxNameLen is the longest file or folder name, in bytes, that can be kept.
const MaxNameLen = 255

// Version is the shard file format version this package writes and reads.
const Version = 3

// HeaderSize is the size of a shard file's readable header.
const HeaderSize = 33

// KeySize is the size of each shard's naming key in the shared block.
const KeySize = mac.KeySize

// PadSize is the size of each shard's check pad in the shared block, and of
// its own key in its file.
const PadSize = 16

// ChecksSize is the size of the own key, own check and naming check that
// follow the shard bytes in a shard file.
const ChecksSize = PadSize + 2*mac.TagSize

// SumSize is the size of the checksum at the end of a shard file.
const SumSize = sha256.Size

// Overhead is how many bytes a shard file holds besides its shard bytes: the
// header, the checks and the checksum.
const Overhead = HeaderSize + ChecksSize + SumSize

// MinLength is the smallest length of the shared block, and so of the bytes in
// each shard.
const MinLength = 4096

const magic = "OXS1"

// flagHardware is the bit of a shard file's flags byte that says the shards
// were made from hardware randomness.
const flagHardware = 0x01

// fixedLen is the length of the shared block's kind, name length and content
// length.
const fixedLen = 1 + 1 + 8

// perShard is how many bytes of the shared block each shard's naming key and
// check pad take.
const perShard = KeySize + PadSize

// chunkSize is how many bytes Split and the checks work on at a time.
const chunkSize = 64 << 10

// maxCombinations is the most combinations of shards Scramble rebuilds from
// one by one to check its work, and the most Unscramble tries.
const maxCombinations = 1000

// maxListed is the most rebuilds a *DisagreeError lists.
const maxListed = 4

// Kind says what was scrambled.
type Kind byte

// The kinds of secret.
const (
	File   Kind = 1 // one file
	Folder Kind = 2 // a folder, packed as a tar archive
	Text   Kind = 3 // text typed at the terminal
)

// Secret is what is scrambled: a file, a folder packed as a tar archive, or
// typed text.
type Secret struct {
	Kind    Kind
	Name    string // the original file or folder name; empty for typed text
	Content []byte
}

// Shard is one shard file.
type Shard struct {
	Set      [16]byte // random, the same in every shard of one scramble
	Required int      // k: how many shards rebuild the secret
	Total    int      // n: how many shards were made
	Number   int      // this shard's number, 1 to Total
	Hardware bool     // the label: made from hardware randomness, as Scramble was told
	Data     []byte   // the shard bytes

	// checks returns the shard's own key, own check and naming check, as
	// Scramble made them or Parse read them. They are secret, so they are
	// not exported, and they are kept behind a function, which fmt and
	// anything else that prints values by reflection shows only as an
	// address. MarshalBinary writes them, so that a shard read with Parse is
	// written back the same.
	checks func() checks
}

// hide returns a function that returns c, for Shard.checks.
func hide(c checks) func() checks {
	return func() checks {
		return c
	}
}

// Format writes s's header fields and the length of its shard bytes, whatever
// the verb. It never writes the shard bytes or the checks.
func (s Shard) Format(f fmt.State, verb rune) {
	hardware := "standard randomness"
	if s.Hardware {
		hardware = "hardware randomness"
	}
	fmt.Fprintf(f, "shard %d of %d, %d needed, set %x, %s, %d shard bytes, %s",
		s.Number, s.Total, s.Required, s.Set, hardware, len(s.Data), hiddenChecks)
}

// checks holds the 48 bytes that follow a shard's shard bytes in its file:
// its own key r, its own check τ and its naming check σ (white paper section
// 10). Whoever sees them, and knows the block, could work out the own key, so
// they must never be shown or logged. A checks value prints only a
// placeholder, whatever the format, and holds the bytes only through a
// pointer, which fmt shows as an address even when it can't use the
// placeholder, as for %p.
type checks struct {
	b *[ChecksSize]byte
}

// newChecks returns checks holding a copy of b, which must be ChecksSize
// bytes.
func newChecks(b []byte) checks {
	c := checks{b: new([ChecksSize]byte)}
	copy(c.b[:], b)
	return c
}

// hiddenChecks is what a checks value prints instead of its bytes.
const hiddenChecks = "[shard checks hidden]"

// String returns a placeholder, never the checks.
func (checks) String() string {
	return hiddenChecks
}

// GoString returns a placeholder, never the checks.
func (checks) GoString() string {
	return hiddenChecks
}

// Format writes a placeholder, never the checks, whatever the verb.
func (checks) Format(f fmt.State, verb rune) {
	io.WriteString(f, hiddenChecks)
}

// Clear sets the shard bytes and the checks of s to zero, for when they are
// no longer needed.
func (s *Shard) Clear() {
	clear(s.Data)
	if s.checks != nil {
		clear(s.checks().b[:])
	}
}

// Randomness is where Scramble gets its random bytes.
type Randomness struct {
	// Set is read for the 16-byte set ID. The set ID is in every shard's
	// header for anyone to see, so it only has to differ between scrambles.
	Set io.Reader

	// Coefficients is read for every other random byte, Need bytes in all:
	// the naming keys, then the check pads, then the sharing coefficients
	// in the order Split reads them, and last the own keys. The shards'
	// secrecy and checks rest on these, so they must be truly
	// unpredictable.
	Coefficients io.Reader

	// Hardware is recorded in every shard, as its label. Set it only if
	// every byte read from Coefficients includes hardware randomness:
	// Scramble can't tell.
	Hardware bool
}

// Options change how Unscramble treats the files it is given.
type Options struct {
	// SkipDamaged leaves out damaged files instead of refusing. Leaving one
	// out can leave out the very file the check rests on, so the check then
	// rests on the other files only.
	SkipDamaged bool
}

// Result is what Unscramble rebuilt, and how. Every position is a position in
// the files given, counting from 0, damaged ones included, and every list of
// positions is in increasing order.
type Result struct {
	Secret  Secret
	Used    []int // the Required files the secret was rebuilt from
	Named   []int // the files whose naming check fails (see the package documentation)
	Skipped []int // the damaged files left out, with Options.SkipDamaged
	Tried   int   // how many rebuilds were made
	Total   int   // how many combinations there are, or 1,001 if more than 1,000
}

// ErrSettings is returned for numbers of shards out of range: at least 2 must
// be required, no more than are made, and at most 255 can be made.
var ErrSettings = errors.New("shard: at least 2 shards must be required, no more than are made, and at most 255 can be made")

// ErrName is returned for a file or folder name that is empty, too long, not
// UTF-8, "." or "..", or contains a slash, backslash or control character.
var ErrName = errors.New("shard: unsafe or invalid name")

// ErrKind is returned for a Secret whose Kind is not File, Folder or Text.
var ErrKind = errors.New("shard: unknown kind of secret")

// ErrLength is returned by MarshalBinary for shard bytes of a length that
// Parse refuses.
var ErrLength = errors.New("shard: the shard bytes are not a length a shard can have")

// ErrNotShard is returned by Parse for data that is not an openxor shard.
var ErrNotShard = errors.New("shard: not an openxor shard")

// ErrVersion is matched, with errors.Is, by the *VersionError that Parse
// returns for a shard written in a format version this package does not read.
var ErrVersion = errors.New("shard: unsupported shard format version")

// VersionError is returned by Parse for a shard written in a format version
// this package does not read: an older one, from before openxor's first
// release, or a newer one. errors.Is(err, ErrVersion) reports true for it.
type VersionError struct {
	Version int // the shard's format version
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("shard: the shard is in format version %d, and this package reads only version %d", e.Version, Version)
}

// Is reports whether target is ErrVersion.
func (e *VersionError) Is(target error) bool {
	return target == ErrVersion
}

// ErrDamaged is returned by Parse for a shard whose checksum does not match,
// or that could not have been written by MarshalBinary.
var ErrDamaged = errors.New("shard: the shard is damaged")

// ErrMismatch is matched, with errors.Is, by the *MismatchError that
// Unscramble returns when no file given confirmed any rebuild it tried.
var ErrMismatch = errors.New("shard: no shard given confirms any rebuild; at least one was made up or changed, or they don't belong together")

// ErrDisagree is matched, with errors.Is, by the *DisagreeError that
// Unscramble returns when some files given confirmed a rebuild, but no rebuild
// was confirmed by all of them.
var ErrDisagree = errors.New("shard: no rebuild is confirmed by every shard given; at least one was made up or changed")

// ErrFormat is returned by Unscramble when every file given confirms a
// rebuild, but what it holds is not laid out the way Scramble lays it out.
var ErrFormat = errors.New("shard: the rebuilt secret is not in openxor's format")

// ErrShares is returned by Combine for shares with repeated or zero x values,
// or of different lengths.
var ErrShares = errors.New("shard: shares need different non-zero x values and the same length")

// ErrCheck is returned by Scramble when rebuilding from the new shards does
// not give back the original. It means a bug or faulty memory, and the shards
// must not be used.
var ErrCheck = errors.New("shard: the new shards did not rebuild the original; do not use them")

// FileError is returned by Unscramble when the file at Position, the first
// such file, isn't a shard or is in another format version. Err is
// ErrNotShard or a *VersionError, and errors.Is and errors.As see it.
type FileError struct {
	Position int
	Err      error
}

func (e *FileError) Error() string {
	return fmt.Sprintf("%v (file %d)", e.Err, e.Position)
}

// Unwrap returns e.Err.
func (e *FileError) Unwrap() error {
	return e.Err
}

// DamagedError is returned by Unscramble when files given are damaged and
// Options.SkipDamaged is not set. errors.Is(err, ErrDamaged) reports true for
// it.
type DamagedError struct {
	Positions []int // every damaged file
}

func (e *DamagedError) Error() string {
	return fmt.Sprintf("shard: %d of the shards given are damaged", len(e.Positions))
}

// Is reports whether target is ErrDamaged.
func (e *DamagedError) Is(target error) bool {
	return target == ErrDamaged
}

// TooFewError is returned by Unscramble when the files given hold fewer
// different shard numbers than it takes to rebuild the secret. When no file
// is left after damaged ones are left out, or none is given, every field is 0.
type TooFewError struct {
	Required int // how many shards rebuild the secret
	Total    int // how many shards were made
	Given    int // how many different shard numbers the files hold
}

func (e *TooFewError) Error() string {
	return fmt.Sprintf("shard: %d shards are needed and %d were given", e.Required, e.Given)
}

// MixedError is returned by Unscramble when it is given shards from different
// scrambles. First is the position of the first file not left out, and Other
// that of the first file whose set ID differs from it.
type MixedError struct {
	First, Other int
}

func (e *MixedError) Error() string {
	return "shard: the shards come from different scrambles"
}

// ConflictError is returned by Unscramble when two shards of the same set
// disagree about how it was made. First is the position of the first file not
// left out, and Other that of the first file that differs from it. Field is
// the first of "flags", "k", "n" and "length" in which they differ. At least
// one of them was changed after it was made.
type ConflictError struct {
	First, Other int
	Field        string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("shard: two shards of the same set disagree about %s; at least one was changed after it was made", e.Field)
}

// MismatchError is returned by Unscramble when no file given confirmed any of
// the rebuilds it tried. errors.Is(err, ErrMismatch) reports true for it.
type MismatchError struct {
	Tried int // how many rebuilds were made
	Total int // how many combinations there are, or 1,001 if more than 1,000
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("%v (tried %d of %s)", ErrMismatch, e.Tried, combinationCount(e.Total))
}

// Is reports whether target is ErrMismatch.
func (e *MismatchError) Is(target error) bool {
	return target == ErrMismatch
}

// DisagreeError is returned by Unscramble when some files given confirmed a
// rebuild, but none was confirmed by every file. errors.Is(err, ErrDisagree)
// reports true for it.
type DisagreeError struct {
	Tried    int       // how many rebuilds were made
	Total    int       // how many combinations there are, or 1,001 if more than 1,000
	Rebuilds []Rebuild // the first 4 rebuilds tried that at least one file confirmed
}

// Rebuild says, for one rebuild that Unscramble tried, which files it was
// rebuilt from, and which files confirmed and didn't confirm it. Every file
// not left out is in exactly one of Confirmed and Rejected.
type Rebuild struct {
	Used, Confirmed, Rejected []int
}

func (e *DisagreeError) Error() string {
	return fmt.Sprintf("%v (tried %d of %s)", ErrDisagree, e.Tried, combinationCount(e.Total))
}

// Is reports whether target is ErrDisagree.
func (e *DisagreeError) Is(target error) bool {
	return target == ErrDisagree
}

// combinationCount writes how many combinations there are, as Result.Total
// counts them.
func combinationCount(total int) string {
	if total > maxCombinations {
		return fmt.Sprintf("more than %d combinations", maxCombinations)
	}
	return fmt.Sprintf("%d combinations", total)
}

// mul returns a·b in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1 (the polynomial
// AES uses). It runs in constant time: no branch depends on a or b.
func mul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= -(b & 1) & a
		b >>= 1
		a = (a << 1) ^ (-(a >> 7) & 0x1b)
	}
	return p
}

// inv returns the multiplicative inverse of a in GF(2^8), and 0 for 0. It
// computes a^254 with a fixed sequence of multiplications, so it runs in
// constant time.
func inv(a byte) byte {
	b := mul(a, a)
	r := b
	for range 6 {
		b = mul(b, b)
		r = mul(r, b)
	}
	return r
}

// mulAdd sets dst[i] ^= c·src[i] for every i in src. It works on eight bytes
// at a time: for each bit position b, it picks out the bytes of src whose bit b
// is set, with masks rather than branches, and adds c·x^b to them. It runs in
// constant time.
func mulAdd(dst, src []byte, c byte) {
	// rep[b] is c·x^b, repeated in all eight bytes.
	var rep [8]uint64
	cb := c
	for b := range rep {
		rep[b] = uint64(cb) * 0x0101010101010101
		cb = mul(cb, 2)
	}
	n := len(src) &^ 7
	for i := 0; i < n; i += 8 {
		y := binary.LittleEndian.Uint64(src[i:])
		var acc uint64
		for b := range rep {
			// 0x01 in each byte whose bit b is set, then 0xff in those bytes.
			bit := (y >> b) & 0x0101010101010101
			acc ^= (bit * 0xff) & rep[b]
		}
		d := binary.LittleEndian.Uint64(dst[i:])
		binary.LittleEndian.PutUint64(dst[i:], d^acc)
	}
	for i := n; i < len(src); i++ {
		dst[i] ^= mul(c, src[i])
	}
}

// weights returns, for each xs[j], the Lagrange basis polynomial for xs
// evaluated at x = at: the product over m ≠ j of (at − xs[m]) / (xs[j] − xs[m]).
// In GF(2^8), subtraction is XOR. The xs must be different.
func weights(xs []byte, at byte) []byte {
	w := make([]byte, len(xs))
	for j, xj := range xs {
		num, den := byte(1), byte(1)
		for m, xm := range xs {
			if m != j {
				num = mul(num, at^xm)
				den = mul(den, xj^xm)
			}
		}
		w[j] = mul(num, inv(den))
	}
	return w
}

// interpolate sets dst to the value at x = at of the polynomial through the
// points (xs[j], ys[j]), byte by byte.
func interpolate(dst, xs []byte, ys [][]byte, at byte) {
	clear(dst)
	for j, w := range weights(xs, at) {
		mulAdd(dst, ys[j], w)
	}
}

func checkSettings(required, total int) error {
	if required < 2 || required > total || total > MaxShards {
		return ErrSettings
	}
	return nil
}

// Split shares secret among total shares so that any required of them rebuild
// it with Combine, and fewer reveal nothing about it. Share i, counting from
// 0, is the value at x = i + 1, which Scramble calls shard number i + 1.
//
// The polynomials' random coefficients are read from rand, which must be truly
// unpredictable, (required − 1) bytes for each byte of secret. They are read
// for 65,536 bytes of secret at a time: for a chunk of m bytes, first the m
// coefficients of x, one for each byte of the chunk in order, then the m of
// x^2, and so on up to x^(required − 1). So byte b of share i is
//
//	secret[b] + c1·x + c2·x^2 + … + c(required−1)·x^(required − 1)
//
// in GF(2^8), with x = i + 1 and cj the coefficient of x^j for byte b.
func Split(secret []byte, required, total int, rand io.Reader) ([][]byte, error) {
	if err := checkSettings(required, total); err != nil {
		return nil, err
	}
	shares := make([][]byte, total)
	for i := range shares {
		shares[i] = make([]byte, len(secret))
	}
	if err := share(shares, secret, required, rand); err != nil {
		return nil, err
	}
	return shares, nil
}

// share sets shares[i], which must be len(secret) bytes, to share i of secret,
// as Split describes, for every i. If reading rand fails, it clears the
// shares and returns the error.
func share(shares [][]byte, secret []byte, required int, rand io.Reader) error {
	// powers[i][j] is (i + 1)^j: what coefficient j is multiplied by in share i.
	powers := make([][]byte, len(shares))
	for i := range powers {
		x := byte(i + 1)
		p := make([]byte, required)
		p[0] = 1
		for j := 1; j < required; j++ {
			p[j] = mul(p[j-1], x)
		}
		powers[i] = p
	}
	width := min(len(secret), chunkSize)
	coeffs := make([]byte, (required-1)*width)
	defer clear(coeffs)
	for start := 0; start < len(secret); start += chunkSize {
		stop := min(start+chunkSize, len(secret))
		m := stop - start
		c := coeffs[:(required-1)*m]
		if _, err := io.ReadFull(rand, c); err != nil {
			for _, s := range shares {
				clear(s)
			}
			return err
		}
		for i, s := range shares {
			dst := s[start:stop]
			copy(dst, secret[start:stop])
			for j := 1; j < required; j++ {
				mulAdd(dst, c[(j-1)*m:j*m], powers[i][j])
			}
		}
	}
	return nil
}

// Combine rebuilds a secret from shares made by Split. xs[i] is the x value of
// shares[i]: its position in Split's result plus one, which is the shard
// number. Combine needs at least as many shares as were required. With fewer
// it returns bytes that reveal nothing about the secret, and it cannot tell.
func Combine(xs []byte, shares [][]byte) ([]byte, error) {
	if len(xs) == 0 || len(xs) != len(shares) {
		return nil, ErrShares
	}
	var seen [256]bool
	for i, x := range xs {
		if x == 0 || seen[x] || len(shares[i]) != len(shares[0]) {
			return nil, ErrShares
		}
		seen[x] = true
	}
	out := make([]byte, len(shares[0]))
	interpolate(out, xs, shares, 0)
	return out, nil
}

// ValidName reports whether name can be kept as the original name of a
// scrambled file or folder: not empty, at most MaxNameLen bytes of UTF-8, not
// "." or "..", and without slashes, backslashes or control characters.
func ValidName(name string) bool {
	if name == "" || len(name) > MaxNameLen || !utf8.ValidString(name) || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func checkSecret(s Secret) error {
	switch s.Kind {
	case Text:
		if s.Name != "" {
			return ErrName
		}
	case File, Folder:
		if !ValidName(s.Name) {
			return ErrName
		}
	default:
		return ErrKind
	}
	return nil
}

// padme rounds n up so that at most O(log log n) bits of it are visible
// (Nikitin et al. 2019).
func padme(n int) int {
	if n < 2 {
		return n
	}
	e := bits.Len(uint(n)) - 1
	s := bits.Len(uint(e))
	z := e - s
	if z <= 0 {
		return n
	}
	mask := 1<<z - 1
	return (n + mask) &^ mask
}

// fieldsLen returns the length of the shared block's fields for s scrambled
// into total shards: kind, name length, name, content length, content, and a
// naming key and a check pad for each shard.
func fieldsLen(s Secret, total int) int {
	return fixedLen + len(s.Name) + len(s.Content) + perShard*total
}

// blockLen returns the length of the shared block for fields of n bytes.
func blockLen(n int) int {
	return max(MinLength, (padme(n)+15)&^15)
}

// validLength reports whether length can be the length of the shared block
// of total shards.
func validLength(length, total int) bool {
	return length >= MinLength && length%16 == 0 && length >= fixedLen+perShard*total
}

// Need returns how many random bytes Scramble reads from
// Randomness.Coefficients to scramble s into total shards, any required of
// which rebuild it: (required − 1) · L + 64 · total, where L is the length of
// the shared block. They are a 32-byte naming key, a 16-byte check pad and a
// 16-byte own key for each shard, and required − 1 sharing coefficients for
// each byte of the block.
func Need(s Secret, required, total int) (int, error) {
	if err := checkSettings(required, total); err != nil {
		return 0, err
	}
	if err := checkSecret(s); err != nil {
		return 0, err
	}
	return (required-1)*blockLen(fieldsLen(s, total)) + (perShard+PadSize)*total, nil
}

// encode lays out s as the block that Scramble shares among total shards,
// with every naming key and check pad 0.
func encode(s Secret, total int) ([]byte, error) {
	if err := checkSecret(s); err != nil {
		return nil, err
	}
	b := make([]byte, blockLen(fieldsLen(s, total)))
	b[0] = byte(s.Kind)
	b[1] = byte(len(s.Name))
	i := 2 + copy(b[2:], s.Name)
	binary.LittleEndian.PutUint64(b[i:i+8], uint64(len(s.Content)))
	copy(b[i+8:], s.Content)
	return b, nil
}

// decode reads the secret from a rebuilt block of total shards. It returns
// ErrFormat if the block is not laid out the way encode lays it out. It looks
// only at the bytes before the naming keys.
func decode(b []byte, total int) (Secret, error) {
	end := len(b) - perShard*total
	if end < fixedLen {
		return Secret{}, ErrFormat
	}
	nameLen := int(b[1])
	lenAt := 2 + nameLen
	contentAt := lenAt + 8
	if contentAt > end {
		return Secret{}, ErrFormat
	}
	size := binary.LittleEndian.Uint64(b[lenAt:contentAt])
	if size > uint64(end-contentAt) {
		return Secret{}, ErrFormat
	}
	stop := contentAt + int(size)
	// Every byte between the content and the naming keys must be 0. The bytes
	// are looked at the same way whatever they hold.
	var stray byte
	for _, c := range b[stop:end] {
		stray |= c
	}
	if stray != 0 {
		return Secret{}, ErrFormat
	}
	s := Secret{Kind: Kind(b[0]), Name: string(b[2:lenAt])}
	if checkSecret(s) != nil {
		return Secret{}, ErrFormat
	}
	s.Content = bytes.Clone(b[contentAt:stop])
	return s, nil
}

// binomial returns the number of ways to choose k of n things, or
// maxCombinations + 1 if that is more.
func binomial(n, k int) int {
	k = min(k, n-k)
	c := 1
	for i := 1; i <= k; i++ {
		c = c * (n - k + i) / i
		if c > maxCombinations {
			return maxCombinations + 1
		}
	}
	return c
}

// nextCombination advances c, an increasing list of positions below n, to the
// next combination in lexicographic order, and reports whether there was one.
func nextCombination(c []int, n int) bool {
	k := len(c)
	for i := k - 1; i >= 0; i-- {
		if c[i] < n-k+i {
			c[i]++
			for j := i + 1; j < k; j++ {
				c[j] = c[j-1] + 1
			}
			return true
		}
	}
	return false
}

// checkSets returns the combinations of shard positions (0 to total − 1) that
// Scramble rebuilds from one by one. See Checks.
func checkSets(required, total int) [][]int {
	c := make([]int, required)
	for i := range c {
		c[i] = i
	}
	if binomial(total, required) > maxCombinations {
		return [][]int{c}
	}
	var sets [][]int
	for {
		sets = append(sets, append([]int(nil), c...))
		if !nextCombination(c, total) {
			return sets
		}
	}
}

// Checks returns how many combinations of required shards out of total
// Scramble rebuilds the secret from, one by one, to check its work, and
// whether that is every combination.
//
// It is every combination when there are at most 1,000. Otherwise it is one:
// shards 1 to k. Scramble then also checks that each of the other shards lies
// on the polynomials through shards 1 to k. Then all n shards lie on the same
// polynomials, whose value at 0 is the secret, so every combination of k
// shards rebuilds it, as surely as if each had been tried.
func Checks(required, total int) (int, bool) {
	if checkSettings(required, total) != nil {
		return 0, false
	}
	return len(checkSets(required, total)), binomial(total, required) <= maxCombinations
}

// agrees reports whether the polynomials through the shares at the positions
// in set, share i being shard number i + 1, take the values want at x = at.
// It works through want a chunk at a time, in buf, which must hold a chunk.
func agrees(shares [][]byte, set []int, at byte, want, buf []byte) bool {
	xs := make([]byte, len(set))
	for j, i := range set {
		xs[j] = byte(i + 1)
	}
	w := weights(xs, at)
	for start := 0; start < len(want); start += chunkSize {
		stop := min(start+chunkSize, len(want))
		got := buf[:stop-start]
		clear(got)
		for j, i := range set {
			mulAdd(got, shares[i][start:stop], w[j])
		}
		if subtle.ConstantTimeCompare(got, want[start:stop]) != 1 {
			return false
		}
	}
	return true
}

// verify checks that every combination of required of the shares, share i
// being shard number i + 1, rebuilds plain. It rebuilds from each combination
// that Checks describes and compares the result with plain. When that is not
// every combination, it also checks that each of the other shares lies on the
// polynomials through the first required shares.
func verify(shares [][]byte, required int, plain []byte) error {
	n := len(shares)
	buf := make([]byte, min(len(plain), chunkSize))
	defer clear(buf)
	sets := checkSets(required, n)
	for _, set := range sets {
		if !agrees(shares, set, 0, plain, buf) {
			return ErrCheck
		}
	}
	if _, every := Checks(required, n); !every {
		for i := required; i < n; i++ {
			if !agrees(shares, sets[0], byte(i+1), shares[i], buf) {
				return ErrCheck
			}
		}
	}
	return nil
}

// writeHeader writes a shard file's header into h, which must be HeaderSize
// bytes.
func writeHeader(h []byte, set [16]byte, hardware bool, required, total, number, length int) {
	copy(h, magic)
	h[4] = Version
	h[5] = 0
	if hardware {
		h[5] = flagHardware
	}
	h[6] = byte(required)
	h[7] = byte(total)
	h[8] = byte(number)
	copy(h[9:25], set[:])
	binary.LittleEndian.PutUint64(h[25:HeaderSize], uint64(length))
}

// makeFiles shares block, a shared block of total shards laid out by encode
// with its naming keys and check pads in place, into total shard files, any
// required of which rebuild it. It reads the sharing coefficients and then
// the own keys from rand, and labels every file with hardware. It checks that
// every combination of required shards rebuilds block, as Checks describes,
// and returns ErrCheck if any differs.
func makeFiles(block []byte, set [16]byte, required, total int, hardware bool, rand io.Reader) ([][]byte, error) {
	length := len(block)
	keysAt, padsAt := length-perShard*total, length-PadSize*total
	ownAt := HeaderSize + length
	tauAt, sigmaAt, sumAt := ownAt+PadSize, ownAt+PadSize+mac.TagSize, ownAt+ChecksSize

	files := make([][]byte, total)
	data := make([][]byte, total)
	for i := range files {
		files[i] = make([]byte, Overhead+length)
		data[i] = files[i][HeaderSize:ownAt:ownAt]
	}
	ok := false
	defer func() {
		if !ok {
			for _, f := range files {
				clear(f)
			}
		}
	}()

	// The sharing coefficients, then last the own keys.
	if err := share(data, block, required, rand); err != nil {
		return nil, err
	}
	for _, f := range files {
		own := f[ownAt:tauAt]
		if _, err := io.ReadFull(rand, own); err != nil {
			return nil, err
		}
		own[PadSize-1] &= 0x7f
	}

	// msg is a header followed by the block without its check pads: what the
	// own checks cover.
	msg := make([]byte, HeaderSize+padsAt)
	defer clear(msg)
	copy(msg[HeaderSize:], block[:padsAt])
	key := make([]byte, mac.KeySize)
	defer clear(key)
	for i, f := range files {
		writeHeader(f[:HeaderSize], set, hardware, required, total, i+1, length)
		copy(msg, f[:HeaderSize])
		copy(key, f[ownAt:tauAt])
		copy(key[PadSize:], block[padsAt+PadSize*i:padsAt+PadSize*(i+1)])
		tau, err := mac.Sum(msg, key)
		if err != nil {
			return nil, err
		}
		copy(f[tauAt:sigmaAt], tau[:])
		clear(tau[:])
		sigma, err := mac.Sum(f[:sigmaAt], block[keysAt+KeySize*i:keysAt+KeySize*(i+1)])
		if err != nil {
			return nil, err
		}
		copy(f[sigmaAt:sumAt], sigma[:])
		clear(sigma[:])
		sum := sha256.Sum256(f[:sumAt])
		copy(f[sumAt:], sum[:])
	}
	if err := verify(data, required, block); err != nil {
		return nil, err
	}
	ok = true
	return files, nil
}

// sameSecret reports whether a and b are the same secret. The contents are
// compared in constant time.
func sameSecret(a, b Secret) bool {
	return a.Kind == b.Kind && a.Name == b.Name && len(a.Content) == len(b.Content) &&
		subtle.ConstantTimeCompare(a.Content, b.Content) == 1
}

// Scramble turns s into total shards, any required of which rebuild it with
// Unscramble. It reads the set ID from r.Set, then Need(s, required, total)
// bytes from r.Coefficients, in this order: the naming keys, then the check
// pads, then the sharing coefficients (see Split), and last the own keys. It
// clears the top bit of each check pad and own key, and labels every shard
// with r.Hardware. If reading fails, Scramble returns that error and no
// shards.
//
// Before returning, Scramble checks its work. It checks that every
// combination of required shards rebuilds the shared block, as Checks
// describes. Then it unscrambles all the shard files in memory, in the order
// 1 to total: that must accept the first rebuild, name no shard and give back
// s exactly. It returns ErrCheck if anything differs.
//
// The shards hold their checks, which MarshalBinary writes. Call Clear on
// each once its file is saved.
func Scramble(s Secret, required, total int, r Randomness) ([]Shard, error) {
	if err := checkSettings(required, total); err != nil {
		return nil, err
	}
	if r.Set == nil || r.Coefficients == nil {
		return nil, errors.New("shard: Scramble needs a reader for the set ID and one for the other random bytes")
	}
	block, err := encode(s, total)
	if err != nil {
		return nil, err
	}
	defer clear(block)
	var set [16]byte
	if _, err := io.ReadFull(r.Set, set[:]); err != nil {
		return nil, err
	}
	// The naming keys, then the check pads, straight into the block.
	length := len(block)
	keysAt, padsAt := length-perShard*total, length-PadSize*total
	if _, err := io.ReadFull(r.Coefficients, block[keysAt:]); err != nil {
		return nil, err
	}
	for i := range total {
		block[padsAt+PadSize*i+PadSize-1] &= 0x7f
	}
	files, err := makeFiles(block, set, required, total, r.Hardware, r.Coefficients)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			for _, f := range files {
				clear(f)
			}
		}
	}()

	res, err := Unscramble(files, Options{})
	defer clear(res.Secret.Content)
	if err != nil || res.Tried != 1 || len(res.Named) != 0 || len(res.Used) != required || !sameSecret(res.Secret, s) {
		return nil, ErrCheck
	}
	for i, p := range res.Used {
		if p != i {
			return nil, ErrCheck
		}
	}

	shards := make([]Shard, total)
	ownAt := HeaderSize + length
	for i, f := range files {
		c := newChecks(f[ownAt : ownAt+ChecksSize])
		// The shard bytes stay where they are, and the rest of the file is
		// cleared.
		clear(f[:HeaderSize])
		clear(f[ownAt:])
		shards[i] = Shard{
			Set:      set,
			Required: required,
			Total:    total,
			Number:   i + 1,
			Hardware: r.Hardware,
			Data:     f[HeaderSize:ownAt:ownAt],
			checks:   hide(c),
		}
	}
	ok = true
	return shards, nil
}

// parsed is a shard file that parse accepted. Its methods return slices of
// the file's bytes, which it doesn't copy.
type parsed struct {
	b       []byte
	set     [16]byte
	flags   byte
	k, n    int
	number  int
	length  int
	present bool // parse accepted it; false for a file left out
}

// header returns the file's header.
func (p *parsed) header() []byte {
	return p.b[:HeaderSize]
}

// data returns the shard bytes.
func (p *parsed) data() []byte {
	return p.b[HeaderSize : HeaderSize+p.length]
}

// headerAndData returns the header and the shard bytes, which a repeat has
// the same as an earlier file.
func (p *parsed) headerAndData() []byte {
	return p.b[:HeaderSize+p.length]
}

// own returns the own key r.
func (p *parsed) own() []byte {
	at := HeaderSize + p.length
	return p.b[at : at+PadSize]
}

// tau returns the own check τ.
func (p *parsed) tau() []byte {
	at := HeaderSize + p.length + PadSize
	return p.b[at : at+mac.TagSize]
}

// named returns what the naming check covers: the header, the shard bytes,
// the own key and the own check.
func (p *parsed) named() []byte {
	return p.b[:HeaderSize+p.length+PadSize+mac.TagSize]
}

// sigma returns the naming check σ.
func (p *parsed) sigma() []byte {
	at := HeaderSize + p.length + PadSize + mac.TagSize
	return p.b[at : at+mac.TagSize]
}

// parse reads a shard file in place, refusing it in the first of the cases of
// white paper section 10 that applies. It returns ErrNotShard if b is not a
// shard file at all, a *VersionError if it is in another format version, and
// ErrDamaged if it is damaged.
func parse(b []byte) (parsed, error) {
	if len(b) < len(magic) || string(b[:len(magic)]) != magic {
		return parsed{}, ErrNotShard
	}
	if len(b) < HeaderSize {
		return parsed{}, ErrDamaged
	}
	if b[4] != Version {
		return parsed{}, &VersionError{Version: int(b[4])}
	}
	// The length field can hold up to 2^64 − 1, so it is compared without
	// overflow.
	if uint64(len(b)) < Overhead || binary.LittleEndian.Uint64(b[25:HeaderSize]) != uint64(len(b))-Overhead {
		return parsed{}, ErrDamaged
	}
	length := len(b) - Overhead
	sumAt := HeaderSize + length + ChecksSize
	sum := sha256.Sum256(b[:sumAt])
	if subtle.ConstantTimeCompare(sum[:], b[sumAt:]) != 1 {
		return parsed{}, ErrDamaged
	}
	p := parsed{b: b, flags: b[5], k: int(b[6]), n: int(b[7]), number: int(b[8]), length: length, present: true}
	copy(p.set[:], b[9:25])
	if p.flags&^flagHardware != 0 || checkSettings(p.k, p.n) != nil || p.number < 1 || p.number > p.n ||
		!validLength(length, p.n) || p.own()[PadSize-1]&0x80 != 0 {
		return parsed{}, ErrDamaged
	}
	return p, nil
}

// Parse reads a shard file written by MarshalBinary. It returns ErrNotShard if
// b is not a shard file at all, a *VersionError if it is a format version this
// package does not read, and ErrDamaged if it was damaged after it was made or
// could not have been written by MarshalBinary.
func Parse(b []byte) (Shard, error) {
	p, err := parse(b)
	if err != nil {
		return Shard{}, err
	}
	c := newChecks(b[HeaderSize+p.length : HeaderSize+p.length+ChecksSize])
	return Shard{
		Set:      p.set,
		Required: p.k,
		Total:    p.n,
		Number:   p.number,
		Hardware: p.flags&flagHardware != 0,
		Data:     bytes.Clone(p.data()),
		checks:   hide(c),
	}, nil
}

// MarshalBinary writes s as a shard file, with the checks Scramble made or
// Parse read. A Shard made any other way has no checks, and is written with
// zero bytes in their place, which no rebuild is likely to be confirmed by.
func (s Shard) MarshalBinary() ([]byte, error) {
	if checkSettings(s.Required, s.Total) != nil || s.Number < 1 || s.Number > s.Total {
		return nil, ErrSettings
	}
	length := len(s.Data)
	if !validLength(length, s.Total) {
		return nil, ErrLength
	}
	b := make([]byte, Overhead+length)
	writeHeader(b[:HeaderSize], s.Set, s.Hardware, s.Required, s.Total, s.Number, length)
	copy(b[HeaderSize:], s.Data)
	sumAt := HeaderSize + length + ChecksSize
	if s.checks != nil {
		copy(b[HeaderSize+length:sumAt], s.checks().b[:])
	}
	sum := sha256.Sum256(b[:sumAt])
	copy(b[sumAt:], sum[:])
	return b, nil
}

// differs returns the first of "flags", "k", "n" and "length" in which a and b
// differ, or "" if they agree about all four.
func differs(a, b *parsed) string {
	switch {
	case a.flags != b.flags:
		return "flags"
	case a.k != b.k:
		return "k"
	case a.n != b.n:
		return "n"
	case a.length != b.length:
		return "length"
	}
	return ""
}

// distinct returns how many different values numbers holds.
func distinct(numbers []byte) int {
	var seen [256]bool
	d := 0
	for _, x := range numbers {
		if !seen[x] {
			seen[x] = true
			d++
		}
	}
	return d
}

// countCombinations returns how many combinations of k of the positions in
// numbers hold k different numbers, or maxCombinations + 1 if that is more.
func countCombinations(numbers []byte, k int) int {
	var times [256]int
	for _, x := range numbers {
		times[x]++
	}
	// ways[j] is how many ways there are to choose j different numbers, and
	// a position for each, from the numbers counted so far.
	ways := make([]int, k+1)
	ways[0] = 1
	for _, m := range times {
		if m == 0 {
			continue
		}
		for j := k; j >= 1; j-- {
			ways[j] = min(maxCombinations+1, ways[j]+min(maxCombinations+1, ways[j-1]*m))
		}
	}
	return ways[k]
}

// combinations calls f with each combination of k positions in numbers that
// hold k different numbers, in the order of white paper section 10, until f
// returns false. Each combination lists its positions in increasing order.
// Combination A comes before combination B when, at the last place where they
// differ, A has the smaller position. f must not keep or change c.
//
// The order depends only on the numbers and their positions. Combinations
// with two positions of the same number are skipped without being counted,
// and without spending time on each one: a position is only tried when the
// positions before it hold enough different numbers to finish the
// combination.
func combinations(numbers []byte, k int, f func(c []int) bool) {
	if k < 1 || k > len(numbers) {
		return
	}
	// firstAt[x] is the first position that holds the number x, or
	// len(numbers) if none does, and before[p] is how many different numbers
	// the positions below p hold.
	var firstAt [256]int
	for x := range firstAt {
		firstAt[x] = len(numbers)
	}
	before := make([]int, len(numbers)+1)
	for p, x := range numbers {
		before[p+1] = before[p]
		if firstAt[x] == len(numbers) {
			firstAt[x] = p
			before[p+1]++
		}
	}
	c := make([]int, k)
	var taken [256]bool
	// fill tries each position last below limit, in increasing order, as
	// c[t−1], with c[t:] already chosen, and then fills c[:t−1] below it. It
	// reports whether f asked to go on.
	var fill func(t, limit int) bool
	fill = func(t, limit int) bool {
		for last := t - 1; last < limit; last++ {
			x := numbers[last]
			if taken[x] {
				continue
			}
			c[t-1] = last
			// The positions below last must hold t − 1 different numbers
			// other than those of c[t−1:].
			free := before[last]
			for _, p := range c[t-1:] {
				if firstAt[numbers[p]] < last {
					free--
				}
			}
			if free < t-1 {
				continue
			}
			if t == 1 {
				if !f(c) {
					return false
				}
				continue
			}
			taken[x] = true
			goOn := fill(t-1, last)
			taken[x] = false
			if !goOn {
				return false
			}
		}
		return true
	}
	fill(k, len(numbers))
}

// confirms reports whether the file p confirms the rebuilt block in msg,
// which holds a header followed by the block: whether its own check is the MAC
// of its header followed by the block without its check pads, under its own
// key and its check pad in the block. It writes p's header into msg, and uses
// key, which must be mac.KeySize bytes, for the key. The comparison takes the
// same time whatever the bytes.
func confirms(p *parsed, msg, key []byte, padsAt int) bool {
	copy(msg, p.header())
	copy(key, p.own())
	pad := HeaderSize + padsAt + PadSize*(p.number-1)
	copy(key[PadSize:], msg[pad:pad+PadSize])
	return mac.Verify(msg[:HeaderSize+padsAt], key, p.tau())
}

// Unscramble rebuilds a secret from shard files made by Scramble, following
// white paper section 10 step by step. Positions count from 0, in the order
// the files are given, damaged ones included.
//
// It refuses with a *FileError if a file isn't a shard or is in another
// format version, and with a *DamagedError naming every damaged file, unless
// opts.SkipDamaged is set: then it leaves them out. It refuses shards of
// different scrambles with a *MixedError, and shards that disagree about how
// they were made with a *ConflictError. A file whose header and shard bytes
// are the same as an earlier file's is a repeat: it isn't rebuilt from, but it
// is checked like every other file. With fewer different shard numbers than
// it takes to rebuild the secret, it returns a *TooFewError.
//
// Then it rebuilds from combinations of Required files with different
// numbers, at most 1,000, in an order that depends only on the numbers and
// positions of the files, never on what they hold: every combination of
// earlier files comes before any that uses a later one. It accepts the first
// rebuild that every file given confirms with its own key, and then names
// every file whose naming check fails. If none is accepted, it returns a
// *MismatchError when no file confirmed any rebuild, and a *DisagreeError
// otherwise.
//
// When it returns an error after leaving damaged files out, Result.Skipped
// says which; the rest of the Result is empty. It never returns or keeps a
// rebuilt block, a key or a check.
func Unscramble(files [][]byte, opts Options) (Result, error) {
	parsedFiles := make([]parsed, len(files))
	var damaged []int
	for i, b := range files {
		p, err := parse(b)
		switch {
		case errors.Is(err, ErrDamaged):
			damaged = append(damaged, i)
		case err != nil:
			return Result{}, &FileError{Position: i, Err: err}
		default:
			parsedFiles[i] = p
		}
	}
	if len(damaged) > 0 && !opts.SkipDamaged {
		return Result{}, &DamagedError{Positions: damaged}
	}
	refused := Result{Skipped: damaged}
	var use []int // the files not left out
	for i := range parsedFiles {
		if parsedFiles[i].present {
			use = append(use, i)
		}
	}
	if len(use) == 0 {
		return refused, &TooFewError{}
	}

	first := &parsedFiles[use[0]]
	for _, i := range use[1:] {
		p := &parsedFiles[i]
		if p.set != first.set {
			return refused, &MixedError{First: use[0], Other: i}
		}
		if field := differs(first, p); field != "" {
			return refused, &ConflictError{First: use[0], Other: i, Field: field}
		}
	}

	// The candidates: every file that isn't a repeat of an earlier one.
	var cand []int
	for _, i := range use {
		p := &parsedFiles[i]
		repeat := false
		for _, c := range cand {
			q := &parsedFiles[c]
			if q.number == p.number && subtle.ConstantTimeCompare(q.headerAndData(), p.headerAndData()) == 1 {
				repeat = true
				break
			}
		}
		if !repeat {
			cand = append(cand, i)
		}
	}
	k, n, length := first.k, first.n, first.length
	numbers := make([]byte, len(cand))
	for j, i := range cand {
		numbers[j] = byte(parsedFiles[i].number)
	}
	if d := distinct(numbers); d < k {
		return refused, &TooFewError{Required: k, Total: n, Given: d}
	}
	total := countCombinations(numbers, k)

	// msg holds a header followed by the rebuilt block.
	msg := make([]byte, HeaderSize+length)
	defer clear(msg)
	block := msg[HeaderSize:]
	key := make([]byte, mac.KeySize)
	defer clear(key)
	padsAt, keysAt := length-PadSize*n, length-perShard*n

	xs := make([]byte, k)
	ys := make([][]byte, k)
	used := make([]int, k)
	confirmed := make([]bool, len(files))
	tried := 0
	accepted, anyConfirmed := false, false
	var listed []Rebuild
	combinations(numbers, k, func(c []int) bool {
		tried++
		for j, ci := range c {
			used[j] = cand[ci]
			xs[j] = numbers[ci]
			ys[j] = parsedFiles[cand[ci]].data()
		}
		interpolate(block, xs, ys, 0)
		// Every file is checked, whatever the others gave.
		every, some := true, false
		for _, i := range use {
			ok := confirms(&parsedFiles[i], msg, key, padsAt)
			confirmed[i] = ok
			every = every && ok
			some = some || ok
		}
		if every {
			accepted = true
			return false
		}
		if some {
			anyConfirmed = true
			if len(listed) < maxListed {
				r := Rebuild{Used: append([]int(nil), used...), Confirmed: []int{}, Rejected: []int{}}
				for _, i := range use {
					if confirmed[i] {
						r.Confirmed = append(r.Confirmed, i)
					} else {
						r.Rejected = append(r.Rejected, i)
					}
				}
				listed = append(listed, r)
			}
		}
		return tried < maxCombinations
	})
	if !accepted {
		if !anyConfirmed {
			return refused, &MismatchError{Tried: tried, Total: total}
		}
		return refused, &DisagreeError{Tried: tried, Total: total, Rebuilds: listed}
	}

	s, err := decode(block, n)
	if err != nil {
		return refused, err
	}
	res := Result{Secret: s, Used: append([]int(nil), used...), Named: []int{}, Skipped: damaged, Tried: tried, Total: total}
	for _, i := range use {
		p := &parsedFiles[i]
		at := keysAt + KeySize*(p.number-1)
		if !mac.Verify(p.named(), block[at:at+KeySize], p.sigma()) {
			res.Named = append(res.Named, i)
		}
	}
	return res, nil
}
