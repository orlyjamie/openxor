#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check openxor's Toeplitz extractor with a second, independent implementation.

Every vector in internal/hwrand/testdata/toeplitz.json is recomputed here from
the definition in that file and in section 5 of the white paper: output bit i
is the XOR, over every input bit j, of x[j] AND s[i - j + n - 1], with bits
numbered from the least significant bit of the first byte. Nothing here is
translated from the Go code. The block sizes are checked against the leftover
hash lemma too.

Uses only the Python 3 standard library:

    python3 -I scripts/check_extractor.py [path/to/toeplitz.json]
"""

import hashlib
import json
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "internal" / "hwrand" / "testdata" / "toeplitz.json"

# The statistical distance from uniform allowed per block, as -log2.
SECURITY_BITS = 64


def expand(label, n):
    """SHA-256(label || i as 8 little-endian bytes) for i = 0, 1, 2 ..., joined, cut to n bytes."""
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode("ascii") + i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[:n])


def toeplitz(seed, x, n, m):
    """y = T.x over GF(2), with T[i][j] = s[i - j + n - 1]."""
    s = int.from_bytes(seed, "little")
    xs = int.from_bytes(x, "little")
    # Reverse the n input bits, so that bit j' of r is x[n - 1 - j']. Then
    # output bit i is the parity of r AND (s >> i), over n bits:
    # sum over j' of x[n - 1 - j'] s[i + j'], which is the definition with j = n - 1 - j'.
    r = int(format(xs, "0%db" % n)[::-1], 2)
    window = (1 << n) - 1
    y = 0
    for i in range(m):
        if bin(r & (s >> i) & window).count("1") & 1:
            y |= 1 << i
    return y.to_bytes(m // 8, "little")


def field(v, name, n):
    if name + "_label" in v:
        return expand(v[name + "_label"], n)
    b = bytes.fromhex(v[name])
    if len(b) != n:
        raise ValueError("%s: %s is %d bytes, want %d" % (v["name"], name, len(b), n))
    return b


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    f = json.loads(path.read_text(encoding="utf-8"))
    failures = 0

    for b in f["blocks"]:
        k = int(b["raw_bytes"] * b["bits_per_byte"])
        m = (k - 2 * SECURITY_BITS) // 64 * 64
        ok = b["input_bits"] == 8 * b["raw_bytes"] and b["output_bits"] == m and m > 0
        print("%s  block for %s: %d raw bytes at %g bits each = %d bits of min-entropy, extracted to %d bits; "
              "statistical distance at most 2^-%d"
              % ("ok  " if ok else "FAIL", b["source"], b["raw_bytes"], b["bits_per_byte"], k, b["output_bits"],
                 (k - b["output_bits"]) // 2))
        failures += not ok

    for v in f["vectors"]:
        n, m = v["input_bits"], v["output_bits"]
        if n % 64 or m % 64 or n <= 0 or m <= 0:
            raise ValueError("%s: sizes must be positive multiples of 64" % v["name"])
        seed = field(v, "seed", (n + m) // 8)
        x = field(v, "input", n // 8)
        got = toeplitz(seed, x, n, m).hex()
        ok = got == v["output"]
        print("%s  %s" % ("ok  " if ok else "FAIL", v["name"]))
        if not ok:
            print("      got  %s\n      want %s" % (got, v["output"]))
        failures += not ok

    if failures:
        print("%d of %d checks failed" % (failures, len(f["blocks"]) + len(f["vectors"])))
        sys.exit(1)
    print("all %d checks passed" % (len(f["blocks"]) + len(f["vectors"])))


if __name__ == "__main__":
    main()
