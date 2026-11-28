// Package pad holds the one-time pad primitives. For now it only has XOR,
// the operation the rest of openxor builds on.
package pad

import "errors"

// ErrLength is returned when the inputs are not all the same length.
var ErrLength = errors.New("pad: inputs differ in length")

// XOR writes a[i] ^ b[i] into dst[i]. All three slices must be the same length.
// dst may be the same slice as a or b.
func XOR(dst, a, b []byte) error {
	if len(a) != len(b) || len(dst) != len(a) {
		return ErrLength
	}
	for i := range a {
		dst[i] = a[i] ^ b[i]
	}
	return nil
}
