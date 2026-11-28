// SPDX-License-Identifier: Apache-2.0

// Package message implements openxor's message format: how a text or file is
// padded, encrypted with one-time pad bytes, authenticated with a one-time MAC,
// and written as a one-line "oxr:" string, a text block or a binary file.
//
// This package never chooses pad bytes. The caller passes exactly the unused
// pad bytes for one message (Need tells you how many), and must erase them
// once the message has been sealed or opened.
//
// See section 7 of the openxor white paper (https://openxor.com/whitepaper).
package message

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
	"unicode"
	"unicode/utf8"

	"openxor.com/mac"
)

// Version is the message format version this package writes and reads.
const Version = 1

// HeaderSize is the size of the version, flags and offset fields.
const HeaderSize = 8

// Overhead is the number of bytes a message adds to its padded plaintext.
const Overhead = HeaderSize + mac.TagSize

// MaxOffset is the largest pad offset the 6-byte offset field can hold.
const MaxOffset = 1<<48 - 1

// MaxNameLen is the longest file name, in bytes, a message can carry.
const MaxNameLen = 255

// MaxContentLen is the largest content, in bytes, a message can carry.
const MaxContentLen = 1<<32 - 1

const flagFile = 1

// Kind says whether a message carries text or a file.
type Kind byte

// The kinds of message.
const (
	KindText Kind = 1
	KindFile Kind = 2
)

// Plain is the content of a message before sealing and after opening.
type Plain struct {
	Kind    Kind
	Name    string // file name; empty for text
	Content []byte
}

// ErrFormat is returned for input that is not a well-formed message.
var ErrFormat = errors.New("message: not a valid openxor message")

// ErrVersion is returned for a message written in a format version this package does not read.
var ErrVersion = errors.New("message: unsupported message version")

// ErrAuth is returned when a message's tag does not verify: it was changed on
// the way, or the pad bytes are not the ones it was sealed with.
var ErrAuth = errors.New("message: message was changed or does not match this pad")

// ErrPad is returned when the pad bytes supplied are not the length the message needs.
var ErrPad = errors.New("message: wrong number of pad bytes")

// ErrOffset is returned for an offset that is not a multiple of 16 or is too large.
var ErrOffset = errors.New("message: pad offset must be a multiple of 16 and at most 2^48 − 1")

// ErrName is returned for a file name that is empty, too long, not UTF-8, or
// contains a path separator or control character.
var ErrName = errors.New("message: unsafe or invalid file name")

// ErrTooLong is returned for content larger than MaxContentLen.
var ErrTooLong = errors.New("message: content too long")

// innerLen is the length of the plaintext before padding: type, length, name, content.
func innerLen(p Plain) int {
	n := 1 + 4 + len(p.Content)
	if p.Kind == KindFile {
		n += 1 + len(p.Name)
	}
	return n
}

// padme rounds n up so that at most O(log log n) bits of it are visible
// (Nikitin et al. 2019).
func padme(n int) int {
	if n < 2 {
		return n
	}
	e := bits.Len(uint(n)) - 1 // floor(log2 n)
	s := bits.Len(uint(e))     // floor(log2 e) + 1
	z := e - s
	if z <= 0 {
		return n
	}
	mask := 1<<z - 1
	return (n + mask) &^ mask
}

func roundUp16(n int) int {
	return (n + 15) &^ 15
}

func check(p Plain) error {
	switch p.Kind {
	case KindText:
		if p.Name != "" {
			return ErrName
		}
	case KindFile:
		if !validName(p.Name) {
			return ErrName
		}
	default:
		return ErrFormat
	}
	if len(p.Content) > MaxContentLen {
		return ErrTooLong
	}
	return nil
}

// validName reports whether name is safe to use as a file name on any system.
func validName(name string) bool {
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

// PaddedSize returns the size of p's padded plaintext: a multiple of 16 that
// hides p's exact length. Text up to 256 bytes is rounded up to a multiple of
// 16; longer text and all files are rounded with Padmé, then to a multiple of 16.
func PaddedSize(p Plain) (int, error) {
	if err := check(p); err != nil {
		return 0, err
	}
	n := innerLen(p)
	if p.Kind == KindText && n <= 256 {
		return roundUp16(n), nil
	}
	return roundUp16(padme(n)), nil
}

// Need returns the number of pad bytes sealing p uses: a one-time MAC key
// followed by one encryption byte per padded plaintext byte.
func Need(p Plain) (int, error) {
	b, err := PaddedSize(p)
	if err != nil {
		return 0, err
	}
	return mac.KeySize + b, nil
}

// Seal encrypts and authenticates p with pad, the Need(p) unused pad bytes
// starting at offset in the sender's outgoing pad. It returns the binary
// message. The caller must erase those pad bytes once Seal returns.
func Seal(p Plain, offset uint64, pad []byte) ([]byte, error) {
	b, err := PaddedSize(p)
	if err != nil {
		return nil, err
	}
	if offset%16 != 0 || offset > MaxOffset {
		return nil, ErrOffset
	}
	if len(pad) != mac.KeySize+b {
		return nil, ErrPad
	}

	plain := make([]byte, b)
	defer clear(plain)
	plain[0] = byte(p.Kind)
	binary.LittleEndian.PutUint32(plain[1:5], uint32(len(p.Content)))
	i := 5
	if p.Kind == KindFile {
		plain[i] = byte(len(p.Name))
		i++
		i += copy(plain[i:], p.Name)
	}
	copy(plain[i:], p.Content)

	msg := make([]byte, HeaderSize+b, HeaderSize+b+mac.TagSize)
	msg[0] = Version
	if p.Kind == KindFile {
		msg[1] = flagFile
	}
	putOffset(msg[2:8], offset)
	subtle.XORBytes(msg[HeaderSize:], plain, pad[mac.KeySize:])

	tag, err := mac.Sum(msg, pad[:mac.KeySize])
	if err != nil {
		return nil, err
	}
	return append(msg, tag[:]...), nil
}

// Inspect reads a binary message's header and returns the pad offset it was
// sealed at and the number of pad bytes needed to open it. It does not check
// the tag; Open does.
func Inspect(msg []byte) (offset uint64, need int, err error) {
	if len(msg) < 1 {
		return 0, 0, ErrFormat
	}
	if msg[0] != Version {
		return 0, 0, ErrVersion
	}
	body := len(msg) - Overhead
	if body < 16 || body%16 != 0 || msg[1]&^flagFile != 0 {
		return 0, 0, ErrFormat
	}
	offset = getOffset(msg[2:8])
	if offset%16 != 0 {
		return 0, 0, ErrFormat
	}
	return offset, mac.KeySize + body, nil
}

// Open verifies and decrypts msg with pad, the pad bytes at the offset Inspect
// reports, from the reader's copy of the sender's pad. If the tag does not
// verify, Open returns ErrAuth and reveals nothing. The caller must erase the
// pad bytes only after Open succeeds.
func Open(msg, pad []byte) (Plain, error) {
	_, need, err := Inspect(msg)
	if err != nil {
		return Plain{}, err
	}
	if len(pad) != need {
		return Plain{}, ErrPad
	}
	signed, tag := msg[:len(msg)-mac.TagSize], msg[len(msg)-mac.TagSize:]
	if !mac.Verify(signed, pad[:mac.KeySize], tag) {
		return Plain{}, ErrAuth
	}

	plain := make([]byte, len(signed)-HeaderSize)
	defer clear(plain)
	subtle.XORBytes(plain, signed[HeaderSize:], pad[mac.KeySize:])
	return decode(plain, msg[1])
}

func decode(b []byte, flags byte) (Plain, error) {
	if len(b) < 5 {
		return Plain{}, ErrFormat
	}
	kind := Kind(b[0])
	n := uint64(binary.LittleEndian.Uint32(b[1:5]))
	rest := b[5:]
	var name string
	switch kind {
	case KindText:
		if flags&flagFile != 0 {
			return Plain{}, ErrFormat
		}
	case KindFile:
		if flags&flagFile == 0 || len(rest) < 1 {
			return Plain{}, ErrFormat
		}
		nl := int(rest[0])
		if len(rest) < 1+nl {
			return Plain{}, ErrFormat
		}
		name = string(rest[1 : 1+nl])
		if !validName(name) {
			return Plain{}, ErrName
		}
		rest = rest[1+nl:]
	default:
		return Plain{}, ErrFormat
	}
	if n > uint64(len(rest)) {
		return Plain{}, ErrFormat
	}
	for _, c := range rest[n:] {
		if c != 0 {
			return Plain{}, ErrFormat
		}
	}
	return Plain{Kind: kind, Name: name, Content: bytes.Clone(rest[:n])}, nil
}

func putOffset(b []byte, v uint64) {
	for i := range 6 {
		b[i] = byte(v >> (8 * i))
	}
}

func getOffset(b []byte) uint64 {
	var v uint64
	for i := range 6 {
		v |= uint64(b[i]) << (8 * i)
	}
	return v
}

// LinePrefix starts every one-line message.
const LinePrefix = "oxr:"

const (
	blockBegin = "-----BEGIN OPENXOR MESSAGE-----"
	blockEnd   = "-----END OPENXOR MESSAGE-----"
)

// Line writes msg as one line: "oxr:" and URL-safe Base64 without padding,
// suitable for posts and chat.
func Line(msg []byte) string {
	return LinePrefix + base64.RawURLEncoding.EncodeToString(msg)
}

// Block writes msg as a text block of 64-character Base64 lines between
// BEGIN and END markers, suitable for email.
func Block(msg []byte) string {
	enc := base64.StdEncoding.EncodeToString(msg)
	var sb strings.Builder
	sb.WriteString(blockBegin + "\n")
	for len(enc) > 64 {
		sb.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	sb.WriteString(enc + "\n" + blockEnd + "\n")
	return sb.String()
}

// Parse reads a message written by Line or Block. Spaces and line breaks
// inside it are ignored, so a line that a chat app wrapped still parses.
func Parse(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	switch {
	case strings.HasPrefix(text, LinePrefix):
		return decodeBase64(base64.RawURLEncoding, text[len(LinePrefix):])
	case strings.HasPrefix(text, blockBegin):
		// Look for the END marker only after BEGIN: the two can share dashes.
		body := text[len(blockBegin):]
		end := strings.Index(body, blockEnd)
		if end < 0 {
			return nil, ErrFormat
		}
		return decodeBase64(base64.StdEncoding, body[:end])
	}
	return nil, ErrFormat
}

func decodeBase64(enc *base64.Encoding, s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	b, err := enc.Strict().DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, ErrFormat
	}
	return b, nil
}
