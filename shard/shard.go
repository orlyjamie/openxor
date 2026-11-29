// SPDX-License-Identifier: Apache-2.0

// Package shard scrambles a file, a folder or a typed secret into shards to
// keep in different places. Any k of the n shards rebuild it, and any k − 1
// reveal nothing about it, however much computing power is used on them,
// provided the random coefficients Scramble is given are truly unpredictable.
// Coefficients from a deterministic generator, such as the operating system's,
// are only as strong as that generator (white paper section 5), so openxor
// makes them from hardware randomness, as it makes pads.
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
// # What is shared
//
// Scramble does not share the bare file. It shares a block that also holds
// the kind and the original name, so neither is visible in a shard:
//
//	offset    size  field
//	0         1     kind: 1 file, 2 folder (packed as a tar archive), 3 typed text
//	1         1     length m of the name, 0 for typed text
//	2         m     the original file or folder name, UTF-8
//	2+m       8     exact length c of the content, little-endian
//	10+m      c     the content
//	10+m+c          zero bytes, up to L−32
//	L−32      32    fingerprint: SHA-256 of everything before it
//
// The block's length L is the length of its fields rounded up with Padmé
// (Nikitin et al. 2019), then to a multiple of 16, and is at least 4096 bytes.
// So a shard's size shows only roughly how big the content is, and anything
// shorter than about 4 KB, such as a recovery phrase or a password, gives
// shards of exactly the same size. Unscramble checks the fingerprint, so it
// knows whether the shards it was given fit together.
//
// Each byte of the block needs k − 1 random coefficients, so Scramble reads
// (k − 1) · L random bytes in all (see Need and Split).
//
// # Shard files
//
// Each shard file has a readable header, the shard bytes and a checksum:
//
//	offset    size  field
//	0         4     magic "OXS1"
//	4         1     format version, 2
//	5         1     flags: bit 0 set if the shards were made from hardware
//	                randomness; the other bits are 0
//	6         1     k: how many shards rebuild the secret
//	7         1     n: how many shards were made
//	8         1     this shard's number, 1 to n
//	9         16    set ID: random, the same in every shard of one scramble
//	25        8     L, little-endian
//	33        L     the shard bytes
//	33+L      32    checksum: SHA-256 of everything before it
//
// Format version 1, from before openxor's first release, had no flags byte:
// its header was 32 bytes, with k at offset 5. This package reads only
// version 2.
//
// The checksum catches accidental damage, such as a failing drive. It does not
// stop deliberate changes, because anyone can compute it again. Nor does the
// fingerprint inside the shared block: it has no secret in it, so it shows
// only that the shards fit together, not that nobody holding shards changed
// what they rebuild (white paper section 10). Detecting a deliberately
// altered shard is open question 1 of the white paper.
//
// # The hardware randomness label
//
// The flags byte records what the caller of Scramble said about the
// randomness (Randomness.Hardware): Scramble can't tell hardware randomness
// from any other. Whoever holds a shard can change the byte and compute the
// checksum again, so the label is information for whoever rebuilds the
// secret, not protection. Unscramble refuses shards of one set whose labels
// disagree, as it does shards that disagree about k or n.
//
// See sections 4.3 and 10 and appendix A of the openxor white paper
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
)

// MaxShards is the most shards one scramble can make. Shard numbers are the
// non-zero elements of GF(2^8).
const MaxShards = 255

// MaxNameLen is the longest file or folder name, in bytes, that can be kept.
const MaxNameLen = 255

// Version is the shard file format version this package writes and reads.
const Version = 2

// HeaderSize is the size of a shard file's readable header.
const HeaderSize = 33

// SumSize is the size of the checksum at the end of a shard file, and of the
// fingerprint at the end of the shared block.
const SumSize = sha256.Size

// MinLength is the smallest length of the shared block, and so of the bytes in
// each shard.
const MinLength = 4096

const magic = "OXS1"

// flagHardware is the bit of a shard file's flags byte that says the shards
// were made from hardware randomness.
const flagHardware = 0x01

// fixedLen is the length of the shared block's fields other than the name,
// the content and the zero bytes: kind, name length, content length and
// fingerprint.
const fixedLen = 1 + 1 + 8 + SumSize

// chunkSize is how many bytes Split and the checks work on at a time.
const chunkSize = 64 << 10

// maxCombinations is the most combinations of shards Scramble rebuilds from
// one by one to check its work, and the most Unscramble tries.
const maxCombinations = 1000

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
}

// Randomness is where Scramble gets its random bytes.
type Randomness struct {
	// Set is read for the 16-byte set ID. The set ID is in every shard's
	// header for anyone to see, so it only has to differ between scrambles.
	Set io.Reader

	// Coefficients is read for the sharing polynomials' random
	// coefficients, Need bytes in the order Split reads them. The shards'
	// secrecy rests on these alone, so they must be truly unpredictable.
	Coefficients io.Reader

	// Hardware is recorded in every shard, as its label. Set it only if
	// every coefficient byte includes hardware randomness: Scramble can't
	// tell.
	Hardware bool
}

// ErrSettings is returned for numbers of shards out of range: at least 2 must
// be required, no more than are made, and at most 255 can be made.
var ErrSettings = errors.New("shard: at least 2 shards must be required, no more than are made, and at most 255 can be made")

// ErrName is returned for a file or folder name that is empty, too long, not
// UTF-8, "." or "..", or contains a slash, backslash or control character.
var ErrName = errors.New("shard: unsafe or invalid name")

// ErrKind is returned for a Secret whose Kind is not File, Folder or Text.
var ErrKind = errors.New("shard: unknown kind of secret")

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
// or whose header could not have been written by MarshalBinary.
var ErrDamaged = errors.New("shard: the shard is damaged")

// ErrMismatch is returned by Unscramble when no combination of the shards
// given rebuilds a block whose fingerprint matches: at least one shard was
// changed after it was made.
var ErrMismatch = errors.New("shard: the shards do not fit together; at least one was changed after it was made")

// ErrFormat is returned by Unscramble when the shards fit together but what
// they hold is not laid out the way Scramble lays it out.
var ErrFormat = errors.New("shard: the rebuilt secret is not in openxor's format")

// ErrShares is returned by Combine for shares with repeated or zero x values,
// or of different lengths.
var ErrShares = errors.New("shard: shares need different non-zero x values and the same length")

// ErrCheck is returned by Scramble when rebuilding from the new shards does
// not give back the original. It means a bug or faulty memory, and the shards
// must not be used.
var ErrCheck = errors.New("shard: the new shards did not rebuild the original; do not use them")

// TooFewError is returned by Unscramble when it is given fewer different
// shards than it takes to rebuild the secret.
type TooFewError struct {
	Required int // how many shards rebuild the secret
	Total    int // how many shards were made
	Given    int // how many different shards were given
}

func (e *TooFewError) Error() string {
	return fmt.Sprintf("shard: %d shards are needed and %d were given", e.Required, e.Given)
}

// MixedError is returned by Unscramble when it is given shards from different
// scrambles. First and Other are positions in the shards it was given.
type MixedError struct {
	First, Other int
}

func (e *MixedError) Error() string {
	return "shard: the shards come from different scrambles"
}

// ConflictError is returned by Unscramble when two shards of the same set
// disagree: they have the same number but different bytes, or different
// settings or labels. At least one of them was changed after it was made.
// First and Other are positions in the shards it was given.
type ConflictError struct {
	First, Other int
}

func (e *ConflictError) Error() string {
	return "shard: two shards of the same set disagree; at least one was changed after it was made"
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
	// powers[i][j] is (i + 1)^j: what coefficient j is multiplied by in share i.
	powers := make([][]byte, total)
	for i := range powers {
		x := byte(i + 1)
		p := make([]byte, required)
		p[0] = 1
		for j := 1; j < required; j++ {
			p[j] = mul(p[j-1], x)
		}
		powers[i] = p
	}
	shares := make([][]byte, total)
	for i := range shares {
		shares[i] = make([]byte, len(secret))
	}
	width := min(len(secret), chunkSize)
	coeffs := make([]byte, (required-1)*width)
	defer clear(coeffs)
	for start := 0; start < len(secret); start += chunkSize {
		stop := min(start+chunkSize, len(secret))
		m := stop - start
		c := coeffs[:(required-1)*m]
		if _, err := io.ReadFull(rand, c); err != nil {
			for _, share := range shares {
				clear(share)
			}
			return nil, err
		}
		for i, share := range shares {
			dst := share[start:stop]
			copy(dst, secret[start:stop])
			for j := 1; j < required; j++ {
				mulAdd(dst, c[(j-1)*m:j*m], powers[i][j])
			}
		}
	}
	return shares, nil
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

// blockLen returns the length of the shared block for fields of n bytes.
func blockLen(n int) int {
	return max(MinLength, (padme(n)+15)&^15)
}

// Need returns how many random bytes Scramble reads from
// Randomness.Coefficients to scramble s into shards, any required of which
// rebuild it: required − 1 for each byte of the shared block.
func Need(s Secret, required int) (int, error) {
	if required < 2 || required > MaxShards {
		return 0, ErrSettings
	}
	if err := checkSecret(s); err != nil {
		return 0, err
	}
	return (required - 1) * blockLen(fixedLen+len(s.Name)+len(s.Content)), nil
}

// encode lays out s as the block that Scramble shares.
func encode(s Secret) ([]byte, error) {
	if err := checkSecret(s); err != nil {
		return nil, err
	}
	b := make([]byte, blockLen(fixedLen+len(s.Name)+len(s.Content)))
	b[0] = byte(s.Kind)
	b[1] = byte(len(s.Name))
	i := 2 + copy(b[2:], s.Name)
	binary.LittleEndian.PutUint64(b[i:i+8], uint64(len(s.Content)))
	copy(b[i+8:], s.Content)
	end := len(b) - SumSize
	sum := sha256.Sum256(b[:end])
	copy(b[end:], sum[:])
	return b, nil
}

// decode reads a rebuilt block. It returns ErrMismatch if the fingerprint does
// not match, and ErrFormat if it matches but the block is not laid out the way
// encode lays it out.
func decode(b []byte) (Secret, error) {
	if len(b) < fixedLen {
		return Secret{}, ErrMismatch
	}
	end := len(b) - SumSize
	sum := sha256.Sum256(b[:end])
	if subtle.ConstantTimeCompare(sum[:], b[end:]) != 1 {
		return Secret{}, ErrMismatch
	}
	nameLen := int(b[1])
	lenAt := 2 + nameLen
	contentAt := lenAt + 8
	if contentAt > end {
		return Secret{}, ErrFormat
	}
	size := binary.LittleEndian.Uint64(b[lenAt:contentAt])
	room := end - contentAt
	if size > uint64(room) {
		return Secret{}, ErrFormat
	}
	stop := contentAt + int(size)
	for _, c := range b[stop:end] {
		if c != 0 {
			return Secret{}, ErrFormat
		}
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

// agrees reports whether the polynomials through the shards at the positions
// in set take the values want at x = at. It works through want a chunk at a
// time, in buf, which must hold a chunk.
func agrees(shards []Shard, set []int, at byte, want, buf []byte) bool {
	xs := make([]byte, len(set))
	for j, i := range set {
		xs[j] = byte(shards[i].Number)
	}
	w := weights(xs, at)
	for start := 0; start < len(want); start += chunkSize {
		stop := min(start+chunkSize, len(want))
		got := buf[:stop-start]
		clear(got)
		for j, i := range set {
			mulAdd(got, shards[i].Data[start:stop], w[j])
		}
		if subtle.ConstantTimeCompare(got, want[start:stop]) != 1 {
			return false
		}
	}
	return true
}

// verify checks that every combination of required shards rebuilds plain. It
// rebuilds from each combination that Checks describes and compares the
// result with plain. When that is not every combination, it also checks that
// each of the other shards lies on the polynomials through the first required
// shards.
func verify(shards []Shard, plain []byte) error {
	k, n := shards[0].Required, len(shards)
	buf := make([]byte, min(len(plain), chunkSize))
	defer clear(buf)
	sets := checkSets(k, n)
	for _, set := range sets {
		if !agrees(shards, set, 0, plain, buf) {
			return ErrCheck
		}
	}
	if _, every := Checks(k, n); !every {
		for i := k; i < n; i++ {
			if !agrees(shards, sets[0], byte(shards[i].Number), shards[i].Data, buf) {
				return ErrCheck
			}
		}
	}
	return nil
}

// Scramble turns s into total shards, any required of which rebuild it with
// Unscramble. It reads the set ID from r.Set, then Need(s, required) bytes
// from r.Coefficients for the sharing polynomials (see Split), and labels
// every shard with r.Hardware. If reading fails, Scramble returns that error
// and no shards.
//
// Before returning, Scramble checks that every combination of required shards
// rebuilds the secret, as Checks describes, comparing each rebuild with the
// original. It returns ErrCheck if any differs.
func Scramble(s Secret, required, total int, r Randomness) ([]Shard, error) {
	if err := checkSettings(required, total); err != nil {
		return nil, err
	}
	if r.Set == nil || r.Coefficients == nil {
		return nil, errors.New("shard: Scramble needs a reader for the set ID and one for the coefficients")
	}
	plain, err := encode(s)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var set [16]byte
	if _, err := io.ReadFull(r.Set, set[:]); err != nil {
		return nil, err
	}
	data, err := Split(plain, required, total, r.Coefficients)
	if err != nil {
		return nil, err
	}
	shards := make([]Shard, total)
	for i := range shards {
		shards[i] = Shard{Set: set, Required: required, Total: total, Number: i + 1, Hardware: r.Hardware, Data: data[i]}
	}
	if err := verify(shards, plain); err != nil {
		for _, d := range data {
			clear(d)
		}
		return nil, err
	}
	return shards, nil
}

// rebuild combines the shards at the positions in picked and decodes the result.
func rebuild(shards []Shard, picked []int) (Secret, error) {
	xs := make([]byte, len(picked))
	ys := make([][]byte, len(picked))
	for j, i := range picked {
		xs[j] = byte(shards[i].Number)
		ys[j] = shards[i].Data
	}
	plain := make([]byte, len(ys[0]))
	defer clear(plain)
	interpolate(plain, xs, ys, 0)
	return decode(plain)
}

// misfits returns the positions in use, other than those in picked, of shards
// that do not lie on the polynomials through the picked shards.
func misfits(shards []Shard, picked, use []int) []int {
	xs := make([]byte, len(picked))
	ys := make([][]byte, len(picked))
	inPicked := map[int]bool{}
	for j, i := range picked {
		xs[j] = byte(shards[i].Number)
		ys[j] = shards[i].Data
		inPicked[i] = true
	}
	var bad []int
	want := make([]byte, len(ys[0]))
	defer clear(want)
	for _, i := range use {
		if inPicked[i] {
			continue
		}
		interpolate(want, xs, ys, byte(shards[i].Number))
		if !bytes.Equal(want, shards[i].Data) {
			bad = append(bad, i)
		}
	}
	return bad
}

// Unscramble rebuilds a secret from shards made by Scramble. It needs at least
// Required different shards of one set. It rebuilds from the first ones given
// and checks the result against the fingerprint stored inside the shards; if
// that fails, it tries other combinations of the shards given, up to 1,000.
//
// It then checks every other shard given against the rebuilt secret, and
// returns the positions in shards of any that do not fit with the shards
// used. Either those or one of the shards used was changed, and the secret
// was rebuilt without them. The same shard given twice counts once. Shards
// whose labels (Shard.Hardware) disagree are refused with a *ConflictError,
// so when Unscramble succeeds, every shard given has the same label.
func Unscramble(shards []Shard) (Secret, []int, error) {
	if len(shards) == 0 {
		return Secret{}, nil, &TooFewError{}
	}
	for _, s := range shards {
		if checkSettings(s.Required, s.Total) != nil || s.Number < 1 || s.Number > s.Total {
			return Secret{}, nil, ErrSettings
		}
	}
	first := shards[0]
	var use []int
	seen := map[int]int{}
	for i, s := range shards {
		if s.Set != first.Set {
			return Secret{}, nil, &MixedError{First: 0, Other: i}
		}
		if s.Required != first.Required || s.Total != first.Total || s.Hardware != first.Hardware || len(s.Data) != len(first.Data) {
			return Secret{}, nil, &ConflictError{First: 0, Other: i}
		}
		if j, ok := seen[s.Number]; ok {
			if !bytes.Equal(shards[j].Data, s.Data) {
				return Secret{}, nil, &ConflictError{First: j, Other: i}
			}
			continue
		}
		seen[s.Number] = i
		use = append(use, i)
	}
	k := first.Required
	if len(use) < k {
		return Secret{}, nil, &TooFewError{Required: k, Total: first.Total, Given: len(use)}
	}
	c := make([]int, k)
	for i := range c {
		c[i] = i
	}
	picked := make([]int, k)
	for range maxCombinations {
		for j, p := range c {
			picked[j] = use[p]
		}
		s, err := rebuild(shards, picked)
		if err == nil {
			return s, misfits(shards, picked, use), nil
		}
		if !errors.Is(err, ErrMismatch) {
			return Secret{}, nil, err
		}
		if !nextCombination(c, len(use)) {
			break
		}
	}
	return Secret{}, nil, ErrMismatch
}

// MarshalBinary writes s as a shard file.
func (s Shard) MarshalBinary() ([]byte, error) {
	if checkSettings(s.Required, s.Total) != nil || s.Number < 1 || s.Number > s.Total {
		return nil, ErrSettings
	}
	n := len(s.Data)
	b := make([]byte, HeaderSize+n+SumSize)
	copy(b, magic)
	b[4] = Version
	if s.Hardware {
		b[5] = flagHardware
	}
	b[6] = byte(s.Required)
	b[7] = byte(s.Total)
	b[8] = byte(s.Number)
	copy(b[9:25], s.Set[:])
	binary.LittleEndian.PutUint64(b[25:33], uint64(n))
	copy(b[HeaderSize:], s.Data)
	end := HeaderSize + n
	sum := sha256.Sum256(b[:end])
	copy(b[end:], sum[:])
	return b, nil
}

// Parse reads a shard file written by MarshalBinary. It returns ErrNotShard if
// b is not a shard file at all, a *VersionError if it is a format version this
// package does not read, and ErrDamaged if it was damaged after it was made.
func Parse(b []byte) (Shard, error) {
	if len(b) < len(magic) || string(b[:len(magic)]) != magic {
		return Shard{}, ErrNotShard
	}
	if len(b) < HeaderSize+SumSize {
		return Shard{}, ErrDamaged
	}
	if b[4] != Version {
		return Shard{}, &VersionError{Version: int(b[4])}
	}
	end := len(b) - SumSize
	n := end - HeaderSize
	if binary.LittleEndian.Uint64(b[25:33]) != uint64(n) {
		return Shard{}, ErrDamaged
	}
	sum := sha256.Sum256(b[:end])
	if subtle.ConstantTimeCompare(sum[:], b[end:]) != 1 {
		return Shard{}, ErrDamaged
	}
	flags := b[5]
	s := Shard{Required: int(b[6]), Total: int(b[7]), Number: int(b[8]), Hardware: flags&flagHardware != 0}
	if flags&^flagHardware != 0 || checkSettings(s.Required, s.Total) != nil || s.Number < 1 || s.Number > s.Total {
		return Shard{}, ErrDamaged
	}
	copy(s.Set[:], b[9:25])
	s.Data = bytes.Clone(b[HeaderSize:end])
	return s, nil
}
