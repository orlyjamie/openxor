#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check openxor's published shard test vectors with a second, independent implementation.

Every vector in shard/testdata/vectors.json is recomputed here from the white
paper's description alone (docs/whitepaper.md): the sharing arithmetic from
section 4.3, the shared block and the shard file from section 10, and the test
pad and the order of the coefficients from appendix A. Nothing here is
translated from the Go code. If the two disagree, one of them doesn't follow
the white paper.

For each vector it checks that the shared block is what section 10 lays out for
the vector's content, that the coefficients are the test pad's first
(k - 1) * L bytes, that every byte of every shard file follows from the block,
the coefficients, the set ID and the label, and that every combination of k of
the published shards rebuilds the block, which holds the content.

Uses only the Python 3 standard library:

    python3 -I scripts/check_shard_vectors.py [path/to/vectors.json]
"""

import hashlib
import itertools
import json
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "shard" / "testdata" / "vectors.json"

# Section 10: the shard file.
MAGIC = b"OXS1"
VERSION = 2
FLAG_HARDWARE = 0x01
HEADER_SIZE = 33

# Section 10: the shared block.
KINDS = {"file": 1, "folder": 2, "text": 3}
MIN_LENGTH = 4096
FINGERPRINT = 32

# Appendix A.4: the coefficients are read this many bytes of the block at a time.
CHUNK = 65536


def gf_mul(a, b):
    """Section 4.3: multiplication in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1."""
    p = 0
    while b:
        if b & 1:
            p ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
    return p


# TIMES[c] maps every byte b to c * b, for bytes.translate.
TIMES = [bytes(gf_mul(c, b) for b in range(256)) for c in range(256)]
INVERSE = [0] + [next(b for b in range(1, 256) if gf_mul(a, b) == 1) for a in range(1, 256)]


def times(c, data):
    """Every byte of data multiplied by c in GF(2^8)."""
    return data.translate(TIMES[c])


def xor(a, b):
    if len(a) != len(b):
        raise ValueError("XOR of byte strings of different lengths")
    return bytes(x ^ y for x, y in zip(a, b))


def test_pad(offset, n):
    """Appendix A.1: block i is SHA-256("openxor test pad" || i as 8 little-endian
    bytes); the test pad is block 0, block 1, block 2 and so on."""
    start = offset % 32
    out = bytearray()
    i = offset // 32
    while len(out) < start + n:
        out += hashlib.sha256(b"openxor test pad" + i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[start:start + n])


def padme(n):
    """Padme (Nikitin et al. 2019): E = floor(log2 n), S = floor(log2 E) + 1, and
    the last E - S bits are rounded up."""
    if n < 2:
        return n
    e = n.bit_length() - 1
    s = e.bit_length()
    mask = (1 << max(e - s, 0)) - 1
    return (n + mask) & ~mask


def block_length(fields):
    """Section 10: the length of the fields rounded up with Padme, then to a
    multiple of 16, and at least 4096 bytes."""
    return max(MIN_LENGTH, -(-padme(fields) // 16) * 16)


def encode_block(kind, name, content):
    """Section 10: kind, name length, name, content length (8 bytes,
    little-endian), content, zero bytes, then SHA-256 of everything before it."""
    name = name.encode("utf-8")
    if kind == "text" and name:
        raise ValueError("typed text has no name")
    if kind != "text" and not 0 < len(name) <= 255:
        raise ValueError("a name is 1 to 255 bytes")
    body = bytes([KINDS[kind], len(name)]) + name + len(content).to_bytes(8, "little") + content
    size = block_length(len(body) + FINGERPRINT)
    body += bytes(size - FINGERPRINT - len(body))
    return body + hashlib.sha256(body).digest()


def decode_block(block):
    """The reverse of encode_block, checking every field."""
    body, fingerprint = block[:-FINGERPRINT], block[-FINGERPRINT:]
    if hashlib.sha256(body).digest() != fingerprint:
        raise ValueError("the fingerprint doesn't match")
    kind = {v: k for k, v in KINDS.items()}[body[0]]
    name_length = body[1]
    name = body[2:2 + name_length].decode("utf-8")
    at = 2 + name_length
    length = int.from_bytes(body[at:at + 8], "little")
    content = body[at + 8:at + 8 + length]
    if len(content) != length or any(body[at + 8 + length:]):
        raise ValueError("the content length or the zero bytes are wrong")
    return kind, name, content


def split(block, k, n, coefficients):
    """Section 4.3 and appendix A.4: byte b of shard x is
    block[b] + c1*x + c2*x^2 + ... + c(k-1)*x^(k-1) in GF(2^8). The
    coefficients are read 65,536 bytes of the block at a time: for a chunk of m
    bytes, first the m coefficients of x, then the m of x^2, and so on."""
    if len(coefficients) != (k - 1) * len(block):
        raise ValueError("there must be k - 1 coefficients for each byte of the block")
    shards = [bytearray() for _ in range(n)]
    used = 0
    for start in range(0, len(block), CHUNK):
        chunk = block[start:start + CHUNK]
        m = len(chunk)
        c = [coefficients[used + j * m:used + (j + 1) * m] for j in range(k - 1)]
        used += (k - 1) * m
        for x in range(1, n + 1):
            value = chunk
            power = 1
            for j in range(k - 1):
                power = gf_mul(power, x)
                value = xor(value, times(power, c[j]))
            shards[x - 1] += value
    return [bytes(s) for s in shards]


def combine(points):
    """Lagrange interpolation at x = 0 of the polynomials through points, a list
    of (x, shard bytes). Subtraction in GF(2^8) is XOR."""
    out = bytes(len(points[0][1]))
    for j, (xj, yj) in enumerate(points):
        weight = 1
        for m, (xm, _) in enumerate(points):
            if m != j:
                weight = gf_mul(weight, gf_mul(xm, INVERSE[xm ^ xj]))
        out = xor(out, times(weight, yj))
    return out


def shard_file(k, n, number, set_id, hardware, data):
    """Section 10: magic, version, flags, k, n, number, set ID, length (8 bytes,
    little-endian), the shard bytes, then SHA-256 of everything before it."""
    flags = FLAG_HARDWARE if hardware else 0
    body = MAGIC + bytes([VERSION, flags, k, n, number]) + set_id + len(data).to_bytes(8, "little") + data
    return body + hashlib.sha256(body).digest()


def parse_shard(b):
    """Read a shard file, checking every field, and return its fields."""
    if b[:4] != MAGIC:
        raise ValueError("no OXS1 magic")
    if b[4] != VERSION:
        raise ValueError("format version %d" % b[4])
    body, checksum = b[:-32], b[-32:]
    if hashlib.sha256(body).digest() != checksum:
        raise ValueError("the checksum doesn't match")
    flags, k, n, number = b[5], b[6], b[7], b[8]
    if flags & ~FLAG_HARDWARE:
        raise ValueError("unknown flags %#x" % flags)
    if not (2 <= k <= n <= 255 and 1 <= number <= n):
        raise ValueError("impossible k, n or number")
    length = int.from_bytes(b[25:33], "little")
    data = body[HEADER_SIZE:]
    if length != len(data):
        raise ValueError("the length field is wrong")
    return {"hardware": bool(flags & FLAG_HARDWARE), "required": k, "total": n,
            "number": number, "set": b[9:25], "data": data}


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    with open(path, encoding="utf-8") as f:
        vectors = json.load(f)
    failures = []
    combinations = 0

    def check(name, what, got, want):
        if got != want:
            failures.append("%s: %s\n    computed %s\n    vector   %s" % (name, what, got, want))

    for v in vectors["vectors"]:
        name = v["name"]
        before = len(failures)
        k, n = v["required"], v["total"]
        content = bytes.fromhex(v["content"])
        file_name = v.get("file_name", "")
        set_id = bytes.fromhex(v["set"])
        check(name, "set ID length", len(set_id), 16)

        block = encode_block(v["kind"], file_name, content)
        check(name, "block", block.hex(), v["block"])
        coefficients = test_pad(0, (k - 1) * len(block))
        check(name, "coefficients", coefficients.hex(), v["coefficients"])

        published = [bytes.fromhex(s) for s in v["shards"]]
        check(name, "number of shards", len(published), n)
        data = split(block, k, n, coefficients)
        for i, d in enumerate(data):
            want = shard_file(k, n, i + 1, set_id, v["hardware"], d)
            got = published[i].hex() if i < len(published) else None
            check(name, "shard %d" % (i + 1), want.hex(), got)

        points = []
        for i, b in enumerate(published):
            try:
                s = parse_shard(b)
            except (ValueError, IndexError) as e:
                failures.append("%s: shard %d doesn't read back: %s" % (name, i + 1, e))
                continue
            got = (s["hardware"], s["required"], s["total"], s["number"], s["set"])
            check(name, "shard %d header" % (i + 1), got, (v["hardware"], k, n, i + 1, set_id))
            points.append((s["number"], s["data"]))
        for subset in itertools.combinations(points, k):
            combinations += 1
            rebuilt = combine(list(subset))
            which = "shards %s" % ", ".join(str(x) for x, _ in subset)
            check(name, "block rebuilt from " + which, rebuilt.hex(), v["block"])
            try:
                check(name, "content rebuilt from " + which,
                      decode_block(rebuilt), (v["kind"], file_name, content))
            except (ValueError, KeyError, UnicodeDecodeError) as e:
                failures.append("%s: the block rebuilt from %s doesn't read: %s" % (name, which, e))
        print(("ok    " if len(failures) == before else "FAIL  ") + name)

    if not vectors["vectors"]:
        failures.append("the file has no shard vectors")
    if failures:
        print()
        for failure in failures:
            print("FAIL  " + failure)
        print("%d problem(s) in %s" % (len(failures), path))
        return 1
    print("All %d shard vectors agree with the white paper, and %d combinations of shards rebuilt them." % (
        len(vectors["vectors"]), combinations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
