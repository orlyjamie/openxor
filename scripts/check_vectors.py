#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check openxor's published test vectors with a second, independent implementation.

Every vector in internal/vectors/testdata/vectors.json is recomputed here from
the white paper's description alone (docs/whitepaper.md): the one-time MAC from
section 4.2, the message format and its encodings from section 7, and the test
pad from appendix A. Nothing here is translated from the Go code. If the two
disagree, one of them doesn't follow the white paper.

Uses only the Python 3 standard library:

    python3 -I scripts/check_vectors.py [path/to/vectors.json]
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "internal" / "vectors" / "testdata" / "vectors.json"

# Section 4.2: the prime field.
P = 2**127 - 1

# Section 7.1: the message header.
VERSION = 0x01
FLAG_FILE = 0x01

# The type byte at the start of the padded plaintext. Section 7.1 names the
# byte but not its values; these are the values the vectors use, shown in
# appendix A.
TYPE_TEXT = 0x01
TYPE_FILE = 0x02

BEGIN = "-----BEGIN OPENXOR MESSAGE-----"
END = "-----END OPENXOR MESSAGE-----"


def test_pad(offset, n):
    """Appendix A: block i is SHA-256("openxor test pad" || i as 8 little-endian
    bytes); the test pad is block 0, block 1, block 2 and so on."""
    start = offset % 32
    out = bytearray()
    i = offset // 32
    while len(out) < start + n:
        out += hashlib.sha256(b"openxor test pad" + i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[start:start + n])


def le(b):
    return int.from_bytes(b, "little")


def one_time_mac(key, data):
    """Section 4.2: tag = (B1*r^L + B2*r^(L-1) + ... + BL*r + s) mod p."""
    if len(key) != 32:
        raise ValueError("a one-time MAC key is 32 bytes")
    # Two 16-byte little-endian integers with the top bit cleared. A value
    # equal to p is reduced to 0.
    r = (le(key[:16]) % 2**127) % P
    s = (le(key[16:]) % 2**127) % P
    # 15-byte blocks, the last possibly shorter; each block of length l
    # becomes LE(block) + 2^(8l).
    blocks = [data[i:i + 15] for i in range(0, len(data), 15)]
    count = len(blocks)
    h = 0
    for j, block in enumerate(blocks, start=1):
        coefficient = le(block) + 2 ** (8 * len(block))
        h += coefficient * pow(r, count - j + 1, P)
    tag = (h % P + s) % P
    return tag.to_bytes(16, "little")


def padme(n):
    """Padme (Nikitin et al. 2019): keep the top bits of n that matter and
    round the rest up. E = floor(log2 n), S = floor(log2 E) + 1, and the last
    E - S bits are rounded up."""
    if n < 2:
        return n
    e = n.bit_length() - 1
    s = e.bit_length()
    last_bits = e - s
    mask = (1 << last_bits) - 1
    return (n + mask) & ~mask


def round16(n):
    return -(-n // 16) * 16


def padded_plaintext(kind, file_name, content):
    """Section 7.1 and 7.2: a type byte, a 4-byte content length, for files a
    name length byte and the UTF-8 name, the content, then zero bytes up to B.
    Text of up to 256 bytes is rounded up to a multiple of 16; longer text and
    all files are rounded up with Padme, then to a multiple of 16."""
    if kind == "text":
        unpadded = bytes([TYPE_TEXT]) + len(content).to_bytes(4, "little") + content
    elif kind == "file":
        name = file_name.encode("utf-8")
        if not 0 < len(name) <= 255:
            raise ValueError("a file name is 1 to 255 bytes")
        unpadded = bytes([TYPE_FILE]) + len(content).to_bytes(4, "little") + bytes([len(name)]) + name + content
    else:
        raise ValueError("unknown kind %r" % kind)
    if kind == "text" and len(unpadded) <= 256:
        size = round16(len(unpadded))
    else:
        size = round16(padme(len(unpadded)))
    return unpadded + bytes(size - len(unpadded))


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def seal(kind, file_name, content, offset, pad):
    """Section 7.1: version, flags, 6-byte little-endian offset, ciphertext,
    then the one-time MAC of everything before it, keyed with the first 32 pad
    bytes. The rest of the pad encrypts the padded plaintext."""
    plain = padded_plaintext(kind, file_name, content)
    if len(pad) != 32 + len(plain):
        raise ValueError("the pad must be 32 + B bytes")
    if offset % 16 or offset >= 2**48:
        raise ValueError("bad offset")
    flags = FLAG_FILE if kind == "file" else 0
    header = bytes([VERSION, flags]) + offset.to_bytes(6, "little")
    ciphertext = xor(plain, pad[32:])
    return header + ciphertext + one_time_mac(pad[:32], header + ciphertext)


def open_message(msg, pad):
    """The reverse of seal: check the tag, decrypt, and read the content."""
    header, ciphertext, tag = msg[:8], msg[8:-16], msg[-16:]
    if one_time_mac(pad[:32], header + ciphertext) != tag:
        raise ValueError("the tag doesn't verify")
    plain = xor(ciphertext, pad[32:])
    kind = {TYPE_TEXT: "text", TYPE_FILE: "file"}[plain[0]]
    length = le(plain[1:5])
    rest = plain[5:]
    name = ""
    if kind == "file":
        name = rest[1:1 + rest[0]].decode("utf-8")
        rest = rest[1 + rest[0]:]
    if any(rest[length:]):
        raise ValueError("the padding isn't all zero bytes")
    return kind, name, rest[:length]


def line(msg):
    """Section 7.3: "oxr:" and unpadded URL-safe Base64."""
    return "oxr:" + base64.urlsafe_b64encode(msg).decode("ascii").rstrip("=")


def block(msg):
    """Section 7.3: BEGIN marker, Base64 in 64-character lines, END marker."""
    text = base64.b64encode(msg).decode("ascii")
    rows = [text[i:i + 64] for i in range(0, len(text), 64)]
    return BEGIN + "\n" + "\n".join(rows) + "\n" + END + "\n"


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    with open(path, encoding="utf-8") as f:
        vectors = json.load(f)
    failures = []
    checked = 0

    def check(name, what, got, want):
        if got != want:
            failures.append("%s: %s\n    computed %s\n    vector   %s" % (name, what, got, want))

    def report(name, before):
        print(("ok    " if len(failures) == before else "FAIL  ") + name)

    for v in vectors["mac"]:
        name = "mac: " + v["name"]
        before = len(failures)
        key = bytes.fromhex(v["key"])
        if v.get("key_pad_offset") is not None:
            check(name, "key", key.hex(), test_pad(v["key_pad_offset"], 32).hex())
        check(name, "tag", one_time_mac(key, bytes.fromhex(v["message"])).hex(), v["tag"])
        report(name, before)
        checked += 1

    for v in vectors["message"]:
        name = "message: " + v["name"]
        before = len(failures)
        content = bytes.fromhex(v["content"])
        file_name = v.get("file_name", "")
        plain = padded_plaintext(v["kind"], file_name, content)
        pad = test_pad(v["offset"], 32 + len(plain))
        check(name, "padded plaintext", plain.hex(), v["padded_plaintext"])
        check(name, "pad", pad.hex(), v["pad"])
        msg = seal(v["kind"], file_name, content, v["offset"], pad)
        check(name, "message", msg.hex(), v["message"])
        check(name, "line", line(msg), v["line"])
        check(name, "block", block(msg), v["block"])
        published = bytes.fromhex(v["message"])
        try:
            got = open_message(published, bytes.fromhex(v["pad"]))
            check(name, "opened", got, (v["kind"], file_name, content))
        except (ValueError, KeyError, IndexError) as e:
            failures.append("%s: the published message doesn't open: %s" % (name, e))
        report(name, before)
        checked += 1

    if checked == 0 or not vectors["mac"] or not vectors["message"]:
        failures.append("the file has no MAC vectors or no message vectors")
    if failures:
        print()
        for failure in failures:
            print("FAIL  " + failure)
        print("%d problem(s) in %s" % (len(failures), path))
        return 1
    print("All %d MAC and %d message vectors agree with the white paper." % (
        len(vectors["mac"]), len(vectors["message"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
