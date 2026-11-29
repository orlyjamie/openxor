#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check openxor's shard format 3 with a second, independent implementation.

Everything here is written from the white paper alone (docs/whitepaper.md): the
one-time MAC from section 4.2, the sharing arithmetic from section 4.3, the
checks of section 4.4, and the shared block, the shard file, scramble, reading
a shard file and unscramble from section 10, with the test pad and the layout
of the test vectors from appendix A. Nothing here is translated from the Go
code. If the two disagree, one of them doesn't follow the white paper.

Given a vectors file, by default shard/testdata/vectors.json, it checks it in
the layout of appendix A.4. For each vector it:

- lays out the block from the inputs and the test pad, shares it, and
  recomputes every naming key K, check pad s, own key r, own check tau, naming
  check sigma, header, shard file and checksum, comparing each with the vector
  byte for byte;
- reads every shard file back, with every check that unscramble makes;
- rebuilds the block from every combination of k shards, when there are at
  most 1,000, and otherwise as scramble checks its work (section 10);
- unscrambles all n shards, which must be accepted at the first rebuild, with
  no shard named;
- runs each negative case through its own unscramble, step by step, and
  compares the whole outcome with the one the vector expects.

With openxor's own vectors file, the default, it then checks that appendix A.4
of the white paper lists every shard exactly as this script made it: the first
16 shard bytes and the SHA-256 of each whole file. And it checks that the file
is what appendix A.4 says in words: what each vector scrambles, with what k, n
and label, its Need and L, how many negative cases each vector has, how they
end and how many shards the accepted ones name.

With --self-test it needs no vectors file. It checks the known answers that the
white paper gives, then makes small sets of shards from fixed pseudo-random
bytes and checks, with this script alone, that honest shards rebuild the file
in any order, and that unscramble refuses forged or changed shards and never
names an honest one. It also checks the case that section 4.4 says format 3
can't protect: when the attacker has read every shard given, so that none is
an anchor, their replacement shards are accepted.

This is a checker for test vectors, not a tool for real secrets. It compares
tags, checksums and shard bytes with hmac.compare_digest and clears the blocks
it rebuilds, as section 10 asks, but Python can't promise that a comparison
takes the same time whatever the bytes, or that no copy is left in memory.

Uses only the Python 3 standard library:

    python3 -I scripts/check_shard_vectors.py [path/to/vectors.json]
    python3 -I scripts/check_shard_vectors.py --self-test
"""

import collections
import hashlib
import hmac
import itertools
import json
import math
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "shard" / "testdata" / "vectors.json"
PAPER = ROOT / "docs" / "whitepaper.md"

# Section 4.2: the prime of the one-time MAC. The same number, 2^127 - 1, is the
# mask that clears the top bit of a 16-byte number.
P = 2**127 - 1

# Section 10: the shard file.
MAGIC = b"OXS1"
VERSION = 3
FLAG_HARDWARE = 0x01
HEADER = 33  # magic, version, flags, k, n, number, set ID and length
EXTRA = 113  # the header, the own key, the own check, the naming check and the checksum

# Section 10: the shared block.
KINDS = {"file": 1, "folder": 2, "text": 3}
KIND_NAMES = {code: kind for kind, code in KINDS.items()}
MIN_LENGTH = 4096

# Section 10: the coefficients are read 65,536 bytes of the block at a time.
CHUNK = 65536

# Section 10: unscramble makes at most 1,000 rebuilds, and a disagreement lists
# up to 4 of them.
MAX_REBUILDS = 1000
LISTED = 4

# Appendix A.4: the set ID of every vector.
TEST_SET = bytes(range(16))

# Comparisons of tags, checksums and shard bytes.
same = hmac.compare_digest


# ---------------------------------------------------------------------------
# GF(2^8), the test pad and the one-time MAC.


def gf_mul(a, b):
    """Section 10, The arithmetic: multiplication in GF(2^8), modulo
    x^8 + x^4 + x^3 + x + 1."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
    return product


# TIMES[c] maps every byte b to c * b, for bytes.translate, and INVERSE[a] * a = 1.
# openxor itself uses no tables indexed by secret bytes (section 4.3); this
# script only checks test vectors.
TIMES = [bytes(gf_mul(c, b) for b in range(256)) for c in range(256)]
INVERSE = [0] + [next(b for b in range(1, 256) if gf_mul(a, b) == 1) for a in range(1, 256)]


def times(c, data):
    """Every byte of data multiplied by c in GF(2^8)."""
    return bytes(data).translate(TIMES[c])


def xor(a, b):
    """a + b in GF(2^8), byte by byte, which is XOR."""
    if len(a) != len(b):
        raise ValueError("XOR of byte strings of different lengths")
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def test_pad(offset, size):
    """Appendix A.1: block i is SHA-256("openxor test pad" || i as 8 little-endian
    bytes), and the test pad is block 0, block 1, block 2 and so on."""
    start = offset % 32
    out = bytearray()
    i = offset // 32
    while len(out) < start + size:
        out += hashlib.sha256(b"openxor test pad" + i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[start:start + size])


def clear_top_bit(value):
    """Section 10: clearing the top bit of a 16-byte value sets bit 7 of its last
    byte to 0."""
    if len(value) != 16:
        raise ValueError("a check pad or own key is 16 bytes")
    return bytes(value[:15]) + bytes([value[15] & 0x7F])


def key_number(half):
    """Section 4.2: 16 bytes read as a little-endian number with the top bit
    cleared, and p read as 0."""
    return (int.from_bytes(half, "little") & P) % P


def mac_hash(data, r):
    """Section 4.2: h = (B1*r^L + B2*r^(L-1) + ... + BL*r) mod p, where each
    15-byte block b, the last possibly shorter, is LE(b) + 2^(8 * len(b)).
    Horner's rule gives the same sum."""
    h = 0
    for at in range(0, len(data), 15):
        block = data[at:at + 15]
        h = (h + int.from_bytes(block, "little") + (1 << (8 * len(block)))) * r % P
    return h


def mac(data, key):
    """Section 4.2: the one-time MAC of data under a 32-byte key whose first 16
    bytes give r and last 16 give s: (h + s) mod p, as 16 bytes little-endian."""
    if len(key) != 32:
        raise ValueError("a one-time MAC key is 32 bytes")
    tag = (mac_hash(data, key_number(key[:16])) + key_number(key[16:])) % P
    return tag.to_bytes(16, "little")


# ---------------------------------------------------------------------------
# Section 10: the shared block, sharing and rebuilding.


def padme(x):
    """Section 10: with E = floor(log2 x) and S = floor(log2 E) + 1, round x up to
    a multiple of 2^(E - S) when E is more than S."""
    if x < 2:
        return x
    e = x.bit_length() - 1
    s = e.bit_length()
    mask = (1 << max(e - s, 0)) - 1
    return (x + mask) & ~mask


def block_length(m, c, n):
    """Section 10: the length of the block's fields, 10 + m + c + 48n bytes,
    rounded up with Padme, then to a multiple of 16, and at least 4096."""
    return max(MIN_LENGTH, -(-padme(10 + m + c + 48 * n) // 16) * 16)


def capped(count):
    """Section 10: a number of combinations, given as 1,001 when there are more
    than 1,000."""
    return count if count <= MAX_REBUILDS else MAX_REBUILDS + 1


def name_ok(raw):
    """Section 10, scramble step 1: a file or folder name is 1 to 255 bytes of
    UTF-8, not . or .., with no /, \\ or control character (U+0000 to U+001F or
    U+007F to U+009F)."""
    if not 1 <= len(raw) <= 255:
        return False
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return False
    if text in (".", ".."):
        return False
    return not any(ch in "/\\" or ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in text)


def check_secret(kind, name, k, n):
    """Section 10, scramble step 1, which Need checks too."""
    if not 2 <= k <= n <= 255:
        raise ValueError("k and n must satisfy 2 <= k <= n <= 255")
    if kind not in KINDS:
        raise ValueError("the kind must be file, folder or text")
    if kind == "text" and name:
        raise ValueError("typed text has no name")
    if kind != "text" and not name_ok(name):
        raise ValueError("the name isn't valid")


def need(kind, name, content_length, k, n):
    """Section 10: Need(secret, k, n) = (k - 1) * L + 64n random bytes."""
    check_secret(kind, name, k, n)
    return (k - 1) * block_length(len(name), content_length, n) + 64 * n


def lay_out_block(kind, name, content, n, naming_keys, check_pads):
    """Section 10, The shared block: kind, name length, name, content length (8
    bytes), content, zero bytes, the naming keys K_1 ... K_n, then the check pads
    s_1 ... s_n."""
    if len(naming_keys) != 32 * n or len(check_pads) != 16 * n:
        raise ValueError("there are 32n bytes of naming keys and 16n of check pads")
    length = block_length(len(name), len(content), n)
    fields = bytes([KINDS[kind], len(name)]) + name + len(content).to_bytes(8, "little") + content
    return fields + bytes(length - 48 * n - len(fields)) + naming_keys + check_pads


def key_in(block, n, j):
    """Section 10: K_j = B[L - 48n + 32(j - 1) : L - 48n + 32j]."""
    start = len(block) - 48 * n + 32 * (j - 1)
    return bytes(block[start:start + 32])


def pad_in(block, n, j):
    """Section 10: s_j = B[L - 16n + 16(j - 1) : L - 16n + 16j]."""
    start = len(block) - 16 * n + 16 * (j - 1)
    return bytes(block[start:start + 16])


def without_pads(block, n):
    """Section 10: M = B[0 : L - 16n], the block without its check pads."""
    return bytes(block[:len(block) - 16 * n])


def share(block, k, n, coefficients):
    """Section 10, Sharing: byte b of shard x is
    block[b] + c1[b]*x + c2[b]*x^2 + ... + c(k-1)[b]*x^(k-1) in GF(2^8). The
    coefficients are read 65,536 bytes of the block at a time: for a chunk of w
    bytes, first the w coefficients of x, then the w of x^2, and so on."""
    if len(coefficients) != (k - 1) * len(block):
        raise ValueError("there must be k - 1 coefficients for each byte of the block")
    shards = [bytearray() for _ in range(n)]
    used = 0
    for start in range(0, len(block), CHUNK):
        chunk = bytes(block[start:start + CHUNK])
        w = len(chunk)
        c = [coefficients[used + i * w:used + (i + 1) * w] for i in range(k - 1)]
        used += (k - 1) * w
        for x in range(1, n + 1):
            value = chunk
            power = 1
            for i in range(k - 1):
                power = gf_mul(power, x)
                value = xor(value, times(power, c[i]))
            shards[x - 1] += value
    return [bytes(s) for s in shards]


def weights(numbers):
    """Section 10, The arithmetic: w_i is the product, over every m other than i,
    of x_m / (x_m + x_i)."""
    out = []
    for i, xi in enumerate(numbers):
        w = 1
        for m, xm in enumerate(numbers):
            if m != i:
                w = gf_mul(w, gf_mul(xm, INVERSE[xm ^ xi]))
        out.append(w)
    return out


def rebuild(points):
    """Section 10, The arithmetic: from shards with different numbers x_1 ... x_k
    and bytes y_1 ... y_k, each byte of the block is the sum over i of
    y_i[b] * w_i. points is a list of (x, shard bytes)."""
    numbers = [x for x, _ in points]
    if len(set(numbers)) != len(numbers) or not all(1 <= x <= 255 for x in numbers):
        raise ValueError("a rebuild needs shards with different numbers from 1 to 255")
    out = bytes(len(points[0][1]))
    for w, (_, y) in zip(weights(numbers), points):
        out = xor(out, times(w, y))
    return bytearray(out)


def wipe(buffer):
    """Section 10, unscramble step 9: clear a rebuilt block."""
    buffer[:] = bytes(len(buffer))


# ---------------------------------------------------------------------------
# Section 10: shard files and scramble.


def header(flags, k, n, number, set_id, length):
    """Section 10, Shard files: magic, version, flags, k, n, number, set ID and
    length, 33 bytes."""
    if len(set_id) != 16:
        raise ValueError("a set ID is 16 bytes")
    return MAGIC + bytes([VERSION, flags, k, n, number]) + bytes(set_id) + length.to_bytes(8, "little")


def finish(head, data, r, block, n):
    """Section 10, Shard files: after the header H_j and the shard bytes come r_j,
    then tau_j = MAC(H_j || M, r_j || s_j), then
    sigma_j = MAC(H_j || data_j || r_j || tau_j, K_j), then the SHA-256 checksum
    of everything before it. j is the number in the header. Returns tau_j,
    sigma_j and the whole file."""
    j = head[8]
    tau = mac(head + without_pads(block, n), r + pad_in(block, n, j))
    signed = bytes(head) + bytes(data) + bytes(r) + tau
    sigma = mac(signed, key_in(block, n, j))
    body = signed + sigma
    return tau, sigma, body + hashlib.sha256(body).digest()


def make_shards(block, k, n, set_id, hardware, coefficients, own_keys):
    """Section 10, scramble steps 4 and 6, for a block already laid out."""
    flags = FLAG_HARDWARE if hardware else 0
    shards = []
    for j, data in enumerate(share(block, k, n, coefficients), start=1):
        head = header(flags, k, n, j, set_id, len(block))
        r = own_keys[j - 1]
        tau, sigma, file = finish(head, data, r, block, n)
        shards.append({"number": j, "K": key_in(block, n, j), "s": pad_in(block, n, j), "r": r,
                       "tau": tau, "sigma": sigma, "header": head, "data": data, "file": file})
    return {"length": len(block), "block": bytes(block), "shards": shards,
            "files": [s["file"] for s in shards]}


def scramble(kind, name, content, k, n, set_id, hardware, randomness):
    """Section 10, scramble steps 1 to 6, with the Need(secret, k, n) random bytes
    given, in the order scramble reads them: the naming keys, the check pads,
    the coefficients, then the own keys."""
    check_secret(kind, name, k, n)
    length = block_length(len(name), len(content), n)
    if len(randomness) != (k - 1) * length + 64 * n:
        raise ValueError("scramble reads exactly Need(secret, k, n) random bytes")
    at = 0

    def read(size):
        nonlocal at
        at += size
        return bytes(randomness[at - size:at])

    naming_keys = read(32 * n)
    check_pads = b"".join(clear_top_bit(read(16)) for _ in range(n))
    coefficients = read((k - 1) * length)
    own_keys = [clear_top_bit(read(16)) for _ in range(n)]
    block = lay_out_block(kind, name, content, n, naming_keys, check_pads)
    return make_shards(block, k, n, set_id, hardware, coefficients, own_keys)


# ---------------------------------------------------------------------------
# Section 10: reading a shard file, and unscramble.

DAMAGE = {
    "short": "it is shorter than a header",
    "length": "its length isn't 113 + L",
    "checksum": "its checksum doesn't match",
    "flags": "a flag other than bit 0 is set",
    "numbers": "k, n and its number don't satisfy 2 <= k <= n <= 255 and 1 <= number <= n",
    "block": "L is less than 4096, isn't a multiple of 16, or is less than 10 + 48n",
    "own key": "the top bit of its own key is set",
}


def read_shard(b):
    """Section 10, Reading a shard file. Returns ("shard", its fields), or, for the
    first case that applies, ("not_shard", None), ("version", its version byte)
    or ("damaged", which check failed, a key of DAMAGE)."""
    b = bytes(b)
    if len(b) < 4 or b[:4] != MAGIC:
        return "not_shard", None
    if len(b) < HEADER:
        return "damaged", "short"
    if b[4] != VERSION:
        return "version", b[4]
    flags, k, n, number = b[5], b[6], b[7], b[8]
    length = int.from_bytes(b[25:33], "little")
    if len(b) != EXTRA + length:
        return "damaged", "length"
    if not same(hashlib.sha256(b[:-32]).digest(), b[-32:]):
        return "damaged", "checksum"
    if flags & ~FLAG_HARDWARE:
        return "damaged", "flags"
    if not (2 <= k <= n <= 255 and 1 <= number <= n):
        return "damaged", "numbers"
    if length < MIN_LENGTH or length % 16 or length < 10 + 48 * n:
        return "damaged", "block"
    end = HEADER + length
    if b[end + 15] & 0x80:
        return "damaged", "own key"
    return "shard", {
        "flags": flags, "k": k, "n": n, "number": number, "set": b[9:25], "length": length,
        "header": b[:HEADER], "data": b[HEADER:end], "r": b[end:end + 16],
        "tau": b[end + 16:end + 32], "sigma": b[end + 32:end + 48],
        "head_data": b[:end], "signed": b[:end + 32],
    }


def count_combinations(numbers, k):
    """Section 10, The order of combinations: how many combinations of k
    candidates hold k different numbers, given as 1,001 when there are more than
    1,000. numbers holds each candidate's number."""
    held = {}
    for x in numbers:
        held[x] = held.get(x, 0) + 1
    ways = [1] + [0] * k
    for count in held.values():
        for size in range(k, 0, -1):
            ways[size] += ways[size - 1] * count
    return capped(ways[k])


def combinations_in_order(candidates, number, k):
    """Section 10, The order of combinations: combination A comes before B when,
    at the last place where they differ, A has the smaller position, and a
    combination with two files of the same number is skipped. candidates are
    positions in increasing order, and number maps each to its number. The
    order depends only on positions and numbers."""
    nums = [number[position] for position in candidates]
    # seen[t]: the numbers held by the first t candidates.
    seen = [frozenset()]
    for x in nums:
        seen.append(seen[-1] | {x})

    def build(size, limit, taken):
        # Combinations of size candidates from the first limit, with different
        # numbers and none in taken, ordered by their last candidate, then the rest
        # the same way.
        if size == 0:
            yield ()
            return
        for last in range(size - 1, limit):
            x = nums[last]
            if x in taken:
                continue
            more = taken | {x}
            # Skip a last candidate that leaves too few different numbers before it,
            # so that every branch followed gives at least one combination.
            if len(seen[last] - more) < size - 1:
                continue
            for rest in build(size - 1, last, more):
                yield rest + (last,)

    for combo in build(k, len(nums), frozenset()):
        yield tuple(candidates[i] for i in combo)


def read_secret(body, length, n):
    """Section 10, unscramble step 7: the kind, name and content read from M', or
    None for a format error."""
    end = length - 48 * n
    kind, m = body[0], body[1]
    if kind not in KIND_NAMES:
        return None
    if kind == KINDS["text"] and m != 0:
        return None
    if 10 + m > end:
        return None
    raw = bytes(body[2:2 + m])
    if kind != KINDS["text"] and not name_ok(raw):
        return None
    c = int.from_bytes(body[2 + m:10 + m], "little")
    if 10 + m + c > end:
        return None
    if any(body[10 + m + c:end]):
        return None
    return KIND_NAMES[kind], raw.decode("utf-8"), bytes(body[10 + m:10 + m + c])


def refused(error, **report):
    outcome = {"outcome": "refused", "error": error}
    outcome.update(report)
    return outcome, None, None


def unscramble(files, skip_damaged=False):
    """Section 10, Unscramble, step by step. Returns the outcome in the layout of
    appendix A.4 and, when a rebuild is accepted, the secret, as (kind, name,
    content), and M', the rebuilt block without its check pads."""
    read = [read_shard(f) for f in files]

    # Step 1: a file that isn't a shard, or is in another version.
    for position, (status, detail) in enumerate(read):
        if status == "not_shard":
            return refused("not_shard", position=position)
        if status == "version":
            return refused("version", position=position, version=detail)

    # Step 2: damaged files are refused or, with --skip-damaged, left out.
    damaged = [position for position, (status, _) in enumerate(read) if status == "damaged"]
    if damaged and not skip_damaged:
        return refused("damaged", damaged=damaged)
    skipped = damaged
    live = [position for position, (status, _) in enumerate(read) if status == "shard"]
    if not live:
        return refused("too_few", skipped=skipped, required=0, made=0, numbers=0)
    shard = {position: read[position][1] for position in live}

    # Step 3: each file in turn must have the first file's set ID, then its flags,
    # k, n and L.
    first = shard[live[0]]
    for position in live[1:]:
        if shard[position]["set"] != first["set"]:
            return refused("mixed", skipped=skipped, first=live[0], other=position)
        for field in ("flags", "k", "n", "length"):
            if shard[position][field] != first[field]:
                return refused("conflict", skipped=skipped, first=live[0], other=position, field=field)
    k, n, length = first["k"], first["n"], first["length"]
    number = {position: shard[position]["number"] for position in live}

    # Step 4: a file whose header and shard bytes are the same as an earlier
    # file's is a repeat. The others are the candidates.
    candidates = []
    for i, position in enumerate(live):
        if not any(same(shard[position]["head_data"], shard[earlier]["head_data"]) for earlier in live[:i]):
            candidates.append(position)

    # Step 5.
    held = len({number[position] for position in candidates})
    if held < k:
        return refused("too_few", skipped=skipped, required=k, made=n, numbers=held)
    total = count_combinations([number[position] for position in candidates], k)

    # Step 6: every file, repeats included, must confirm a rebuild with its own
    # key and its own check.
    tried = 0
    listed = []
    for used in combinations_in_order(candidates, number, k):
        if tried == MAX_REBUILDS:
            break
        tried += 1
        block = rebuild([(number[position], shard[position]["data"]) for position in used])
        body = without_pads(block, n)
        confirmed, rejected = [], []
        for position in live:
            g = shard[position]
            check = mac(g["header"] + body, g["r"] + pad_in(block, n, g["number"]))
            (confirmed if same(check, g["tau"]) else rejected).append(position)
        if not rejected:
            return accept(block, body, live, shard, skipped, list(used), tried, total, n, length)
        if confirmed and len(listed) < LISTED:
            listed.append({"used": list(used), "confirmed": confirmed, "rejected": rejected})
        wipe(block)

    # Step 8.
    if not listed:
        return refused("mismatch", skipped=skipped, tried=tried, combinations=total)
    return refused("disagree", skipped=skipped, tried=tried, combinations=total, rebuilds=listed)


def accept(block, body, live, shard, skipped, used, tried, total, n, length):
    """Section 10, unscramble step 7: read the secret from M', then name every
    file whose naming check fails under the naming key for its number in the
    rebuild."""
    secret = read_secret(body, length, n)
    if secret is None:
        wipe(block)
        return refused("format", skipped=skipped)
    named = []
    for position in live:
        g = shard[position]
        if not same(mac(g["signed"], key_in(block, n, g["number"])), g["sigma"]):
            named.append(position)
    wipe(block)
    outcome = {"outcome": "accepted", "skipped": skipped, "used": used, "named": named,
               "tried": tried, "combinations": total}
    return outcome, secret, body


# ---------------------------------------------------------------------------
# Checking the vectors file (appendix A.4).


class Malformed(ValueError):
    """The vectors file doesn't follow the layout of appendix A.4."""


HEX = set("0123456789abcdef")
VECTOR_KEYS = {"name", "kind", "content", "required", "total", "hardware", "set", "need",
               "randomness", "length", "block", "shards", "negative"}
SHARD_KEYS = {"number", "K", "s", "r", "tau", "sigma", "header", "file"}

# What appendix A.4 says in words about openxor's own vectors file, so that a
# vector or negative case dropped or changed there can't leave the appendix
# out of date. For each vector, in order: its kind, file name, content, k, n,
# label (hardware randomness or not), Need and L, and how many negative cases
# it has.
PAPER_VECTORS = (
    ("text", "", b"Hasta la vista, baby", 2, 2, True, 4224, 4096, 17),
    ("text", "", b"Hasta la vista, baby", 3, 5, True, 8512, 4096, 13),
    ("file", "notes.txt", b"I'll be back.\n", 2, 2, False, 4224, 4096, 2),
    ("file", "notes.txt", b"I'll be back.\n", 3, 5, True, 8512, 4096, 2),
    ("file", "counting.bin", bytes(i % 256 for i in range(5000)), 3, 5, True, 11072, 5376, 2),
    ("text", "", b"Hasta la vista, baby", 2, 16, True, 5120, 4096, 3),
)
PAPER_FIELDS = ("its kind", "its file name", "its content", "k", "n", "its label (hardware randomness)", "Need",
                "L", "how many negative cases it has")
# How many negative cases end in each way: accepted, or refused with each error.
PAPER_OUTCOMES = {"accepted": 11, "mismatch": 6, "disagree": 4, "conflict": 5, "damaged": 4, "too_few": 4,
                  "mixed": 2, "not_shard": 1, "version": 1, "format": 1}
# How many accepted cases name each number of shards.
PAPER_NAMED = {1: 5, 0: 6}
# The first vector's last case gives whole files from a block whose kind byte
# is 7, refused with a format error.
PAPER_FIRST_LAST = ("format", 7)
# The sentences of appendix A.4 that give the numbers above.
PAPER_SENTENCES = (
    "`Need` is 4,224 bytes for 2 of 2, 8,512 for 3 of 5, 11,072 for `counting.bin` and 5,120 for 2 of 16.",
    "There are 39: 17 for the typed secret's 2-of-2 vector, 13 for its 3-of-5 vector, 2 for each of the next "
    "three and 3 for the 2-of-16 vector.",
    "11 must be accepted, giving back the vector's own secret and naming exactly the changed shards that weren't "
    "left out as damaged: one shard in 5 of them, and none in the other 6.",
    "The other 28 must be refused: 6 as a mismatch, 4 as a disagreement, 5 as a conflict, 4 as damaged, 4 as too "
    "few shards, 2 as shards of different scrambles, and 1 each as not a shard, another version and a format error.",
)


def get(obj, key, kind, where):
    """obj[key], which must be there and of the type appendix A.4 gives."""
    if not isinstance(obj, dict) or key not in obj:
        raise Malformed("%s has no %r" % (where, key))
    value = obj[key]
    if kind is bytes:
        if not isinstance(value, str) or len(value) % 2 or not set(value) <= HEX:
            raise Malformed("%s: %r isn't lowercase hexadecimal" % (where, key))
        return bytes.fromhex(value)
    if kind is int and isinstance(value, bool):
        raise Malformed("%s: %r isn't an integer" % (where, key))
    if not isinstance(value, kind):
        raise Malformed("%s: %r isn't of type %s" % (where, key, kind.__name__))
    return value


def only(obj, allowed, where, fail):
    """Report keys that appendix A.4 doesn't give."""
    extra = sorted(set(obj) - set(allowed)) if isinstance(obj, dict) else []
    if extra:
        fail.append("%s has keys appendix A.4 doesn't give: %s" % (where, ", ".join(extra)))


def show(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return repr(value)


def difference(got, want):
    """None if two byte strings are equal, otherwise where they first differ."""
    got, want = bytes(got), bytes(want)
    if got == want:
        return None
    for i in range(min(len(got), len(want))):
        if got[i] != want[i]:
            return "%d and %d bytes, first differing at byte %d: %s and %s" % (
                len(got), len(want), i, got[i:i + 16].hex(), want[i:i + 16].hex())
    return "%d and %d bytes, the same up to the shorter length" % (len(got), len(want))


def check_rebuilds(block, points, k):
    """Appendix A.4 and scramble step 7: every combination of k shards rebuilds
    the block, when there are at most 1,000. When there are more, shards 1 to k
    do, and every other shard lies on the same polynomials, which holds when it
    rebuilds the block in place of shard k. points is a list of (number, shard
    bytes). Returns the problems and how many rebuilds were made."""
    if len(points) < k:
        return ["only %d shards read back, fewer than k = %d" % (len(points), k)], 0
    if math.comb(len(points), k) <= MAX_REBUILDS:
        subsets = [list(subset) for subset in itertools.combinations(points, k)]
    else:
        subsets = [points[:k]] + [points[:k - 1] + [extra] for extra in points[k:]]
    problems = []
    for subset in subsets:
        which = ", ".join(str(x) for x, _ in subset)
        try:
            rebuilt = rebuild(subset)
        except ValueError as e:
            problems.append("can't rebuild from shards %s: %s" % (which, e))
            continue
        if not same(rebuilt, block):
            problems.append("the block rebuilt from shards %s differs: %s" % (which, difference(rebuilt, block)))
    return problems, len(subsets)


def check_unscramble_all(files, k, n, secret, body):
    """Appendix A.4: all n files, given in the order 1 to n, are accepted at the
    first rebuild, from the first k, with nothing named and nothing left out."""
    outcome, got, got_body = unscramble(files)
    want = {"outcome": "accepted", "skipped": [], "used": list(range(k)), "named": [], "tried": 1,
            "combinations": capped(math.comb(n, k))}
    if outcome != want:
        return ["unscramble of all %d shards, in order\n    gave     %s\n    expected %s" % (
            n, show(outcome), show(want))]
    if got != secret:
        return ["unscramble of all %d shards gave back another secret: %r" % (n, got)]
    if got_body != body:
        return ["unscramble of all %d shards accepted a block other than the one scrambled" % n]
    return []


def given_file(item, vector_index, published, where):
    """Appendix A.4, Each file given: a whole file, or a shard's file with edits
    written over it in order, then cut, then with its checksum kept or computed
    again."""
    if not isinstance(item, dict):
        raise Malformed("%s isn't an object" % where)
    if "file" in item:
        if set(item) != {"file"}:
            raise Malformed("%s gives a whole file and other keys" % where)
        return get(item, "file", bytes, where)
    unknown = set(item) - {"shard", "vector", "edits", "cut", "checksum"}
    if unknown:
        raise Malformed("%s has keys appendix A.4 doesn't give: %s" % (where, ", ".join(sorted(unknown))))
    source = get(item, "vector", int, where) if "vector" in item else vector_index
    if not 0 <= source < len(published) or published[source] is None:
        raise Malformed("%s: there is no vector %d to take a shard from" % (where, source))
    number = get(item, "shard", int, where)
    if not 1 <= number <= len(published[source]):
        raise Malformed("%s: vector %d has no shard %d" % (where, source, number))
    b = bytearray(published[source][number - 1])
    for edit in get(item, "edits", list, where) if "edits" in item else []:
        if not isinstance(edit, dict) or set(edit) != {"offset", "bytes"}:
            raise Malformed("%s: an edit must have exactly offset and bytes" % where)
        offset = get(edit, "offset", int, where)
        new = get(edit, "bytes", bytes, where)
        if offset < 0 or offset + len(new) > len(b):
            raise Malformed("%s: an edit goes past the end of the file" % where)
        b[offset:offset + len(new)] = new
    if "cut" in item:
        cut = get(item, "cut", int, where)
        if not 0 <= cut <= len(b):
            raise Malformed("%s: the cut is longer than the file" % where)
        del b[cut:]
    checksum = get(item, "checksum", str, where)
    if checksum == "recompute":
        if len(b) < 32:
            raise Malformed("%s: a file of fewer than 32 bytes has no checksum to compute again" % where)
        b[-32:] = hashlib.sha256(b[:-32]).digest()
    elif checksum != "keep":
        raise Malformed("%s: checksum must be keep or recompute" % where)
    return bytes(b)


def check_negative(where, index, case, published, secret, body, fail):
    """Appendix A.4, Each negative case: give the files to this script's
    unscramble and compare the whole outcome with the one expected. An accepted
    case must give back the vector's own secret, and name exactly the files
    given that aren't as scramble wrote them, apart from any left out as
    damaged. No outcome may name a file given exactly as scramble wrote it
    (section 4.4, Theorem 2). Returns the outcome expected."""
    if isinstance(case, dict) and isinstance(case.get("name"), str):
        where = "%s, negative case %r" % (where, case["name"])
    only(case, ("name", "given", "skip_damaged", "expect"), where, fail)
    get(case, "name", str, where)
    items = get(case, "given", list, where)
    given = [given_file(item, index, published, "%s, file %d" % (where, i)) for i, item in enumerate(items)]
    skip = get(case, "skip_damaged", bool, where)
    expect = get(case, "expect", dict, where)
    outcome, got, got_body = unscramble(given, skip)
    if outcome != expect:
        fail.append("%s: the outcome differs\n    computed %s\n    vector   %s" % (where, show(outcome), show(expect)))
    honest = set(published[index])
    for label, result in (("computed", outcome), ("expected", expect)):
        named = result.get("named") if result.get("outcome") == "accepted" else None
        if isinstance(named, list):
            wrong = [p for p in named if isinstance(p, int) and 0 <= p < len(given) and given[p] in honest]
            if wrong:
                fail.append("%s: the %s outcome names files given exactly as scramble wrote them, at %s" % (
                    where, label, wrong))
    if outcome["outcome"] == "accepted":
        if got != secret:
            fail.append("%s: unscramble accepted a secret other than the vector's own: %r" % (where, got))
        elif got_body != body:
            fail.append("%s: unscramble accepted a block other than the vector's, with the same secret" % where)
    # An accepted case names exactly the files given that aren't as scramble
    # wrote them and weren't left out as damaged.
    if expect.get("outcome") == "accepted" and isinstance(expect.get("named"), list):
        skipped = expect.get("skipped") if isinstance(expect.get("skipped"), list) else []
        changed = [p for p, f in enumerate(given) if f not in honest and p not in skipped]
        if expect["named"] != changed:
            fail.append("%s: the vector names %s, but the changed files that weren't left out are at %s" % (
                where, show(expect["named"]), show(changed)))
    return expect


def check_vector(index, v, published, fail, totals):
    """Appendix A.4, What a checker does, for one vector."""
    if not isinstance(v, dict):
        raise Malformed("vector %d isn't an object" % index)
    name = get(v, "name", str, "vector %d" % index)

    def check(what, got, want):
        if got != want:
            fail.append("%s: %s\n    computed %s\n    vector   %s" % (name, what, show(got), show(want)))

    def check_bytes(what, got, want):
        problem = difference(got, want)
        if problem:
            fail.append("%s: %s differs: computed and vector are %s" % (name, what, problem))

    kind = get(v, "kind", str, name)
    if kind not in KINDS:
        raise Malformed("%s: the kind %r isn't text, file or folder" % (name, kind))
    only(v, VECTOR_KEYS | ({"file_name"} if kind != "text" else set()), name, fail)
    file_name = get(v, "file_name", str, name) if kind != "text" else ""
    raw_name = file_name.encode("utf-8")
    content = get(v, "content", bytes, name)
    k = get(v, "required", int, name)
    n = get(v, "total", int, name)
    hardware = get(v, "hardware", bool, name)
    set_id = get(v, "set", bytes, name)
    check_bytes("the set ID", set_id, TEST_SET)
    try:
        check_secret(kind, raw_name, k, n)
    except ValueError as e:
        raise Malformed("%s: scramble would refuse it: %s" % (name, e))

    # The block length, Need and the random bytes, which are test pad bytes 0 to Need - 1.
    length = block_length(len(raw_name), len(content), n)
    check("the block length L", length, get(v, "length", int, name))
    size = (k - 1) * length + 64 * n
    check("Need(secret, k, n)", size, get(v, "need", int, name))
    randomness = test_pad(0, size)
    check_bytes("the random bytes (test pad bytes 0 to Need - 1)", randomness, get(v, "randomness", bytes, name))

    # Scramble, and compare every value with the vector's.
    made = scramble(kind, raw_name, content, k, n, set_id, hardware, randomness)
    block = made["block"]
    check_bytes("the block", block, get(v, "block", bytes, name))
    shards = get(v, "shards", list, name)
    check("the number of shards", n, len(shards))
    for mine, theirs in zip(made["shards"], shards):
        at = "shard %d" % mine["number"]
        only(theirs, SHARD_KEYS, "%s, %s" % (name, at), fail)
        check(at + ": number", mine["number"], get(theirs, "number", int, name))
        for key, what in (("K", "naming key K"), ("s", "check pad s"), ("r", "own key r"),
                          ("tau", "own check tau"), ("sigma", "naming check sigma"), ("header", "header")):
            check_bytes("%s: %s" % (at, what), mine[key], get(theirs, key, bytes, name))
        theirs_file = get(theirs, "file", bytes, name)
        check_bytes(at + ": checksum", mine["file"][-32:], theirs_file[-32:])
        check_bytes(at + ": file", mine["file"], theirs_file)

    # Read every published shard file back, as unscramble does.
    files = published[index]
    if files is None:
        raise Malformed("%s: a shard has no file" % name)
    points = []
    for j, b in enumerate(files, start=1):
        status, detail = read_shard(b)
        if status != "shard":
            reason = DAMAGE.get(detail, "") if status == "damaged" else (
                "version %d" % detail if detail is not None else "")
            fail.append("%s: shard %d doesn't read back: %s %s" % (name, j, status, reason))
            continue
        fields = tuple(detail[key] for key in ("flags", "k", "n", "number", "set", "length"))
        check("shard %d: header fields" % j, fields,
              (FLAG_HARDWARE if hardware else 0, k, n, j, set_id, length))
        rewritten = header(detail["flags"], detail["k"], detail["n"], detail["number"], detail["set"], detail["length"])
        check_bytes("shard %d: header written again from its fields" % j, rewritten, b[:HEADER])
        points.append((detail["number"], detail["data"]))

    # Rebuild from every combination of k shards, then unscramble all n in order.
    problems, rebuilt = check_rebuilds(block, points, k)
    fail.extend("%s: %s" % (name, problem) for problem in problems)
    totals["rebuilds"] += rebuilt
    secret = (kind, file_name, content)
    body = without_pads(block, n)
    fail.extend("%s: %s" % (name, problem) for problem in check_unscramble_all(files, k, n, secret, body))

    # Every negative case, counted as appendix A.4 counts them: by how each
    # ends, and by how many shards each accepted one names.
    negatives = get(v, "negative", list, name)
    for c, case in enumerate(negatives):
        try:
            expect = check_negative("%s, negative case %d" % (name, c), index, case, published, secret, body, fail)
        except Malformed as e:
            fail.append(str(e))
        else:
            accepted = expect.get("outcome") == "accepted"
            totals["outcomes"][str(expect.get("outcome") if accepted else expect.get("error"))] += 1
            if accepted and isinstance(expect.get("named"), list):
                totals["named"][len(expect["named"])] += 1
        totals["negative"] += 1
    if index == 0 and negatives:
        totals["first_last"] = whole_files_case(negatives[-1])

    totals["described"].append((kind, file_name, content, k, n, hardware, size, length, len(negatives)))
    totals["listing"].append(listing(kind, file_name, k, n, made))


def whole_files_case(case):
    """For a negative case that gives whole files only, all of which read as
    shards with different numbers: the error it expects, and the kind byte of
    the block rebuilt from those files. Otherwise None."""
    items = case.get("given") if isinstance(case, dict) else None
    expect = case.get("expect") if isinstance(case, dict) else None
    if not isinstance(items, list) or not items or not isinstance(expect, dict):
        return None
    points = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"file"} or not isinstance(item["file"], str):
            return None
        try:
            status, detail = read_shard(bytes.fromhex(item["file"]))
        except ValueError:
            return None
        if status != "shard":
            return None
        points.append((detail["number"], detail["data"]))
    try:
        block = rebuild(points)
    except ValueError:
        return None
    kind = block[0]
    wipe(block)
    return expect.get("error"), kind


def listing(kind, file_name, k, n, made):
    """Appendix A.4, The shards: one vector's entry in the white paper's list,
    from the shards this script made. First its header, with the shard's number
    shown as nn, then, for each shard, its first 16 shard bytes and the SHA-256
    of its whole file."""
    label = "typed secret" if kind == "text" else "%s %s" % (kind, file_name)
    h = made["shards"][0]["header"]
    lines = ["%s, %d of %d  %s %s %s %s %s nn %s %s" % (
        label, k, n, h[0:4].hex(), h[4:5].hex(), h[5:6].hex(), h[6:7].hex(), h[7:8].hex(),
        h[9:25].hex(), h[25:33].hex())]
    width = len(str(n))
    for s in made["shards"]:
        f = s["file"]
        lines.append("  shard %*d  %s  %s" % (width, s["number"], f[HEADER:HEADER + 16].hex(),
                                             hashlib.sha256(f).hexdigest()))
    return "\n".join(lines) + "\n"


def check_paper(entries):
    """Appendix A.4 lists every shard of every vector. The list must be exactly
    what this script made, as a block of its own in the white paper, so that the
    values printed there can't drift from the vectors file. Returns the problems."""
    want = "```\n" + "\n".join(entries) + "```\n"
    try:
        paper = PAPER.read_text(encoding="utf-8")
    except OSError as e:
        return ["can't read the white paper to check its list of shards: %s" % e]
    if want in paper:
        return []
    return ["white paper appendix A.4 doesn't list the shards exactly as this script made them. "
            "The list, between the lines of three backquotes, should be:\n" + want]


def brief(value):
    """A value to show in a message: long byte strings by length and SHA-256."""
    if isinstance(value, bytes) and len(value) > 32:
        return "%d bytes with SHA-256 %s" % (len(value), hashlib.sha256(value).hexdigest())
    return show(value)


def check_described(totals):
    """Appendix A.4 says in words what each vector scrambles, its Need and L,
    how many negative cases each has, how they end, what the accepted ones
    name, and what the first vector's last case is. Check that openxor's own
    vectors file is what it says, and that the white paper still says it.
    Returns the problems."""
    problems = []
    described = totals["described"]
    if len(described) != len(PAPER_VECTORS):
        problems.append("appendix A.4 describes %d vectors, and the file has %d" % (len(PAPER_VECTORS), len(described)))
    for i, (got, want) in enumerate(zip(described, PAPER_VECTORS)):
        for field, a, b in zip(PAPER_FIELDS, got, want):
            if a != b:
                problems.append("vector %d: appendix A.4 gives %s as %s, and the file has %s" % (
                    i, field, brief(b), brief(a)))
    for what, got, want in (("how the negative cases end", dict(totals["outcomes"]), PAPER_OUTCOMES),
                            ("how many shards the accepted cases name", dict(totals["named"]), PAPER_NAMED)):
        if got != want:
            problems.append("%s: appendix A.4 says %s, and the file has %s" % (what, show(want), show(got)))
    if totals["first_last"] != PAPER_FIRST_LAST:
        problems.append("the first vector's last negative case should give only whole files, from a block whose "
                        "kind byte is 7, refused with a format error; it gives %s" % show(totals["first_last"]))
    try:
        paper = PAPER.read_text(encoding="utf-8")
    except OSError as e:
        return problems + ["can't read the white paper to check appendix A.4: %s" % e]
    for sentence in PAPER_SENTENCES:
        if sentence not in paper:
            problems.append("white paper appendix A.4 no longer says, as this script expects: " + sentence)
    return problems


def check_vectors(path, paper=False):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print("FAIL  can't read %s: %s" % (path, e))
        return 1
    if not isinstance(data, dict) or data.get("format") != 3:
        found = json.dumps(data["format"]) if isinstance(data, dict) and "format" in data else "missing"
        print("FAIL  %s doesn't hold shard format 3 vectors: its \"format\" is %s, not 3." % (path, found))
        print("      This script checks shard format 3, in the layout of white paper appendix A.4.")
        print("      Format 2's vectors, which have no \"format\", were replaced by format 3's in Draft 0.5.")
        print("      To check this script without a vectors file, add --self-test.")
        return 1

    fail = []
    only(data, ("about", "format", "about_randomness", "vectors"), "the file", fail)
    try:
        get(data, "format", int, "the file")
        get(data, "about", str, "the file")
        get(data, "about_randomness", str, "the file")
        vectors = get(data, "vectors", list, "the file")
    except Malformed as e:
        print("FAIL  %s" % e)
        return 1
    if not vectors:
        fail.append("the file has no shard vectors")

    # Every vector's published shard files, for cases that take a shard from another vector.
    published = []
    for i, v in enumerate(vectors):
        try:
            shards = get(v, "shards", list, "vector %d" % i)
            published.append([get(s, "file", bytes, "vector %d, a shard" % i) for s in shards])
        except Malformed:
            published.append(None)

    totals = {"rebuilds": 0, "negative": 0, "listing": [], "described": [], "outcomes": collections.Counter(),
              "named": collections.Counter(), "first_last": None}
    for i, v in enumerate(vectors):
        name = v["name"] if isinstance(v, dict) and isinstance(v.get("name"), str) else "vector %d" % i
        before = len(fail)
        try:
            check_vector(i, v, published, fail, totals)
        except Malformed as e:
            fail.append(str(e))
        print(("ok    " if len(fail) == before else "FAIL  ") + name)

    # The white paper's list of shards is checked only against openxor's own
    # vectors file, and only once every vector in it is right.
    if paper and not fail:
        problems = check_paper(totals["listing"])
        print(("ok    " if not problems else "FAIL  ") + "the list of shards in white paper appendix A.4")
        fail.extend(problems)
        problems = check_described(totals)
        print(("ok    " if not problems else "FAIL  ") + "what white paper appendix A.4 says about the vectors "
              "and their negative cases")
        fail.extend(problems)

    if fail:
        print()
        for failure in fail:
            print("FAIL  " + failure)
        print("%d problem(s) in %s" % (len(fail), path))
        return 1
    print("All %d shard vectors agree with the white paper: %d rebuilds from combinations of their shards "
          "gave their blocks, and all %d negative cases had the outcome expected." % (
              len(vectors), totals["rebuilds"], totals["negative"]))
    return 0


# ---------------------------------------------------------------------------
# --self-test: checks with this script alone, from fixed pseudo-random bytes.


class Stream:
    """Fixed pseudo-random bytes for the self-test: SHA-256 in counter mode, as for
    the test pad (appendix A.1), but under other text, so that each test has
    bytes of its own. They aren't random, and are only for testing."""

    def __init__(self, label):
        self.label = ("openxor shard self-test: " + label).encode("utf-8")
        self.counter = 0
        self.buffer = bytearray()

    def read(self, size):
        while len(self.buffer) < size:
            self.buffer += hashlib.sha256(self.label + self.counter.to_bytes(8, "little")).digest()
            self.counter += 1
        out = bytes(self.buffer[:size])
        del self.buffer[:size]
        return out

    def below(self, limit):
        """A number from 0 to limit - 1."""
        return int.from_bytes(self.read(8), "little") % limit

    def shuffle(self, items):
        items = list(items)
        for i in range(len(items) - 1, 0, -1):
            j = self.below(i + 1)
            items[i], items[j] = items[j], items[i]
        return items


def make_set(stream, kind, name, content, k, n, hardware=True, set_id=None):
    """Scramble with bytes from stream in place of real randomness."""
    raw = name.encode("utf-8")
    set_id = stream.read(16) if set_id is None else set_id
    made = scramble(kind, raw, content, k, n, set_id, hardware, stream.read(need(kind, raw, len(content), k, n)))
    made.update(k=k, n=n, set=set_id, secret=(kind, name, content), body=without_pads(made["block"], n))
    return made


def check_work(made):
    """Section 10, scramble step 7: the shards rebuild the block, and unscramble of
    all n files, in the order 1 to n, accepts the first rebuild, names no shard
    and gives back the secret exactly."""
    points = [(s["number"], s["data"]) for s in made["shards"]]
    problems, _ = check_rebuilds(made["block"], points, made["k"])
    return problems + check_unscramble_all(made["files"], made["k"], made["n"], made["secret"], made["body"])


def changed(file, offset, new, checksum=True):
    """file with the bytes new written from offset and, unless told otherwise, its
    checksum computed again, as someone changing it on purpose could."""
    b = bytearray(file)
    b[offset:offset + len(new)] = new
    if checksum:
        b[-32:] = hashlib.sha256(b[:-32]).digest()
    return bytes(b)


def checks_redone(file, block, n):
    """file with its own check, naming check and checksum computed again for
    block, keeping its header, shard bytes and own key, as someone who knows
    block and has read the file could."""
    length = len(block)
    head, data = file[:HEADER], file[HEADER:HEADER + length]
    return finish(head, data, file[HEADER + length:HEADER + length + 16], block, n)[2]


def made_up(stream, k, n, number, set_id, length, hardware=True):
    """A shard file made up by someone who has never seen the block: a right
    header and checksum, with random shard bytes, own key and checks."""
    head = header(FLAG_HARDWARE if hardware else 0, k, n, number, set_id, length)
    body = head + stream.read(length) + clear_top_bit(stream.read(16)) + stream.read(32)
    return body + hashlib.sha256(body).digest()


def cancelled(stream, file_a, file_b, numbers, length):
    """file_a and file_b, numbered numbers[0] and numbers[1], with their first 64
    shard bytes changed so that the changes cancel in a rebuild from shards
    numbered numbers: d_a * w_a + d_b * w_b = 0 in every byte, with the weights
    w of section 10. Their checksums are computed again."""
    w = weights(numbers)
    a, b = bytearray(file_a), bytearray(file_b)
    for offset in range(HEADER, HEADER + min(64, length)):
        d = 1 + stream.below(255)
        a[offset] ^= d
        b[offset] ^= gf_mul(gf_mul(d, w[0]), INVERSE[w[1]])
    for x in (a, b):
        x[-32:] = hashlib.sha256(x[:-32]).digest()
    return bytes(a), bytes(b)


def expect(problems, what, got, want):
    if got != want:
        problems.append("%s\n    got      %s\n    expected %s" % (what, show(got), show(want)))


def run(problems, what, made, files, skip_damaged=False):
    """Unscramble files, and check what must hold whatever the outcome: an
    accepted rebuild gives back made's own secret and block, and no file given
    exactly as scramble wrote it is named, or reported as damaged, not a shard
    or in another version."""
    outcome, secret, body = unscramble(files, skip_damaged)
    honest = {p for p, f in enumerate(files) if f in made["files"]}
    if outcome["outcome"] == "accepted":
        if secret != made["secret"] or body != made["body"]:
            problems.append("%s: accepted something other than what was scrambled: %s" % (what, show(outcome)))
        if set(outcome["named"]) & honest:
            problems.append("%s: named an honest shard: %s" % (what, show(outcome)))
    blamed = set(outcome.get("damaged", [])) | ({outcome["position"]} if "position" in outcome else set())
    if blamed & honest:
        problems.append("%s: blamed an honest shard: %s" % (what, show(outcome)))
    return outcome


def expect_refused(problems, what, outcome, errors=("mismatch", "disagree")):
    if outcome["outcome"] != "refused" or outcome["error"] not in errors:
        problems.append("%s: expected a refusal (%s)\n    got      %s" % (what, " or ".join(errors), show(outcome)))


# Appendix A.2: key, message and tag.
MAC_ANSWERS = (
    (test_pad(0, 32), b"", "fa513609e61ee5fc5306d7d4309db359"),
    (test_pad(32, 32), bytes(1), "0a06df80d696dc4569f086530158ed02"),
    (test_pad(64, 32), bytes(range(15)), "0a30c15fbecbc54b285a2e9ed9ba7374"),
    (test_pad(96, 32), bytes(range(16)), "03ea260c87ff796fdbe4c13ff0f7b413"),
    (test_pad(128, 32), b"Hasta la vista, baby. I'll be back.", "9a8ad33388ef35564d38fcc2ae383214"),
    (b"\xff" * 32, b"\xff" * 16, "00000000000000000000000000000000"),
    (bytes.fromhex("fe" + "ff" * 15) * 2, b"\xff" * 45, "ffffffffffffffffffffffffffffff7d"),
)


def test_known_answers(p):
    """Known answers that the white paper gives."""
    expect(p, "test pad bytes 0 to 63 (appendix A.1)", test_pad(0, 64).hex(),
           "d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9"
           "003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9")
    expect(p, "d1 times 02 in GF(2^8) (section 10)", "%02x" % gf_mul(0xD1, 0x02), "b9")
    expect(p, "bytes whose inverse is wrong", [a for a in range(1, 256) if gf_mul(a, INVERSE[a]) != 1], [])
    for i, (key, message, tag) in enumerate(MAC_ANSWERS, start=1):
        expect(p, "one-time MAC %d (appendix A.2)" % i, mac(message, key).hex(), tag)
    expect(p, "Padme of 1,105 bytes (appendix A.3)", padme(1105), 1152)

    # Section 4.4: a typed secret fits in a 4,096-byte block if it is at most
    # 4,086 - 48n bytes, and from 86 shards on even an empty one doesn't.
    for c, n, fits in ((3990, 2, True), (3991, 2, False), (3846, 5, True), (3847, 5, False),
                       (0, 85, True), (0, 86, False)):
        expect(p, "a typed secret of %d bytes in %d shards fits in 4,096 bytes" % (c, n),
               block_length(0, c, n) == MIN_LENGTH, fits)

    # Section 4.4, Bounds: L, the shard file's size, and l = ceil((33 + L - 16n) / 15).
    for what, m, c, n, length, size, ell in (
            ("2 of 2, typed secret", 0, 20, 2, 4096, 4209, 274),
            ("3 of 5, 100 MB file", 9, 100000000, 5, 100663296, 100663409, 6710884),
            ("128 of 255, typed secret", 0, 20, 255, 12288, 12401, 550)):
        got = block_length(m, c, n)
        expect(p, what + ": L", got, length)
        expect(p, what + ": shard file size", EXTRA + got, size)
        expect(p, what + ": l", -(-(33 + got - 16 * n) // 15), ell)

    # Appendix A.4, One block, worked through.
    secret = b"Hasta la vista, baby"
    expect(p, "Need for the worked block", need("text", b"", len(secret), 2, 2), 4224)
    made = scramble("text", b"", secret, 2, 2, TEST_SET, True, test_pad(0, 4224))
    block = made["block"]
    expect(p, "the worked block: L", len(block), 4096)
    for what, got, want in (
            ("kind and name length", block[0:2], "0300"),
            ("content length", block[2:10], "1400000000000000"),
            ("content", block[10:30], secret.hex()),
            ("3,970 zero bytes", block[30:4000], "00" * 3970),
            ("K_1", block[4000:4032], "d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9"),
            ("K_2", block[4032:4064], "003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9"),
            ("s_1", block[4064:4080], "021cea8fad0a7e4801f305d928799d31"),
            ("s_2", block[4080:4096], "60dc3a66871791744a504df345a1126e"),
            ("the coefficient of byte 0", test_pad(96, 1), "d1"),
            ("shard 1, byte 0", made["shards"][0]["data"][:1], "d2"),
            ("shard 2, byte 0", made["shards"][1]["data"][:1], "ba")):
        expect(p, "the worked block: " + what, bytes(got).hex(), want)
    expect(p, "the worked block: shard file size", [len(s["file"]) for s in made["shards"]], [4209, 4209])


ROUND_TRIPS = (
    # kind, name, content length, k, n
    ("text", "", 20, 2, 2),
    ("text", "", 0, 2, 16),
    ("text", "", 3990, 2, 2),  # the longest typed secret in a 4,096-byte block with two shards
    ("text", "", 3991, 2, 2),  # one byte more
    ("file", "notes.txt", 14, 3, 5),
    ("file", "café  notes.txt", 5000, 3, 4),
    ("file", "a" * 255, 1, 4, 4),
    ("folder", "photos", 300, 2, 3),
    ("file", "big.bin", 70000, 3, 4),  # a block of more than 65,536 bytes: two chunks of coefficients
    ("text", "", 50, 3, 20),  # more than 1,000 combinations, so scramble's check takes its other path
)


def test_round_trips(p):
    """Honest shards, any k or more of them, in any order and with copies,
    rebuild the file at the first try, with no shard named."""
    for i, (kind, name, size, k, n) in enumerate(ROUND_TRIPS):
        s = Stream("round trip %d" % i)
        made = make_set(s, kind, name, s.read(size), k, n, hardware=bool(i % 2))
        what = "%s of %d bytes, %d of %d" % (kind, size, k, n)
        expect(p, what + ": file sizes", sorted({len(f) for f in made["files"]}), [EXTRA + made["length"]])
        p.extend("%s: %s" % (what, problem) for problem in check_work(made))
        for _ in range(4):
            count = k + s.below(n - k + 1)
            chosen = s.shuffle(range(n))[:count]
            files = [made["files"][j] for j in chosen]
            for _ in range(s.below(3)):
                files.insert(s.below(len(files) + 1), files[s.below(len(files))])
            candidates = [q for q, f in enumerate(files) if f not in files[:q]]
            numbers = [made["files"].index(f) + 1 for f in files]
            want = {"outcome": "accepted", "skipped": [], "used": candidates[:k], "named": [], "tried": 1,
                    "combinations": capped(math.comb(count, k))}
            label = "%s: shards %s given" % (what, numbers)
            expect(p, label, run(p, label, made, files), want)


def test_reading(p):
    """Section 10, Reading a shard file: each refusal, in its order."""
    s = Stream("reading")
    made = make_set(s, "text", "", b"secret", 2, 3)
    good = made["files"][0]
    status, fields = read_shard(good)
    expect(p, "an honest file", status, "shard")
    if status == "shard":
        again = header(fields["flags"], fields["k"], fields["n"], fields["number"], fields["set"], fields["length"])
        expect(p, "its header written again from its fields", again, good[:HEADER])

    def raw(k=2, n=3, number=1, size=4096, top_bit=False):
        head = header(FLAG_HARDWARE, k, n, number, bytes(16), size)
        r = bytearray(s.read(16))
        r[15] = (r[15] | 0x80) if top_bit else (r[15] & 0x7F)
        body = head + s.read(size) + bytes(r) + s.read(32)
        return body + hashlib.sha256(body).digest()

    for what, b, want in (
            ("an empty file", b"", ("not_shard", None)),
            ("3 bytes of the magic", MAGIC[:3], ("not_shard", None)),
            ("another magic", b"OXS2" + good[4:], ("not_shard", None)),
            ("the magic alone", MAGIC, ("damaged", "short")),
            ("32 bytes", good[:32], ("damaged", "short")),
            ("32 bytes in version 2", changed(good[:32], 4, b"\x02", False), ("damaged", "short")),
            ("33 bytes in version 2", changed(good[:33], 4, b"\x02", False), ("version", 2)),
            ("version 1", changed(good, 4, b"\x01", False), ("version", 1)),
            ("version 2", changed(good, 4, b"\x02", False), ("version", 2)),
            ("version 4", changed(good, 4, b"\x04", False), ("version", 4)),
            ("one byte short", changed(good[:-1], 0, b""), ("damaged", "length")),
            ("one byte too many", changed(good + b"\x00", 0, b""), ("damaged", "length")),
            ("a length field of 2^64 - 1", changed(good, 25, b"\xff" * 8), ("damaged", "length")),
            ("a changed byte", changed(good, 40, bytes([good[40] ^ 1]), False), ("damaged", "checksum")),
            ("flag bit 1", changed(good, 5, b"\x03"), ("damaged", "flags")),
            ("flag bit 7", changed(good, 5, b"\x80"), ("damaged", "flags")),
            ("k = 1", changed(good, 6, b"\x01"), ("damaged", "numbers")),
            ("k more than n", changed(good, 6, b"\x04"), ("damaged", "numbers")),
            ("k = n = 1", changed(good, 6, b"\x01\x01"), ("damaged", "numbers")),
            ("number 0", changed(good, 8, b"\x00"), ("damaged", "numbers")),
            ("number more than n", changed(good, 8, b"\x04"), ("damaged", "numbers")),
            ("L = 4080", raw(size=4080), ("damaged", "block")),
            ("L = 4104, not a multiple of 16", raw(size=4104), ("damaged", "block")),
            ("L less than 10 + 48n", raw(n=100), ("damaged", "block")),
            ("n = 255 and L = 12240", raw(n=255, number=255, size=12240), ("damaged", "block")),
            ("the top bit of the own key", raw(top_bit=True), ("damaged", "own key")),
            ("the top bit of the own key, set by an edit", changed(good, HEADER + 4096 + 15, bytes([good[HEADER + 4096 + 15] | 0x80])), ("damaged", "own key"))):
        expect(p, what, read_shard(b), want)
    for what, b in (("a made-up file of the right shape", raw()),
                    ("n = 255 and L = 12256", raw(n=255, number=255, size=12256))):
        expect(p, what, read_shard(b)[0], "shard")


def custom_set(stream, fields, k=2, n=3, length=4096):
    """The files of shards of a block laid out by hand: fields, zero bytes, then
    naming keys and check pads, with right headers, checks and checksums."""
    pads = b"".join(clear_top_bit(stream.read(16)) for _ in range(n))
    block = fields + bytes(length - 48 * n - len(fields)) + stream.read(32 * n) + pads
    own = [clear_top_bit(stream.read(16)) for _ in range(n)]
    return make_shards(block, k, n, stream.read(16), True, stream.read((k - 1) * length), own)


def test_refusals(p):
    """Section 10, Unscramble: each refusal, with what it reports."""
    s = Stream("refusals")
    a = make_set(s, "text", "", b"Hasta la vista, baby", 2, 3)
    a1, a2, a3 = a["files"]
    length = a["length"]
    broken = changed(a2, 40, bytes([a2[40] ^ 1]), False)
    cut = a3[:-1]
    v2 = changed(a1, 4, b"\x02", False)

    def check(what, files, want, skip=False):
        expect(p, what, run(p, what, a, files, skip), want)

    def no(error, **report):
        out = {"outcome": "refused", "error": error}
        out.update(report)
        return out

    def yes(used, named, tried=1, combinations=1, skipped=()):
        return {"outcome": "accepted", "skipped": list(skipped), "used": used, "named": named,
                "tried": tried, "combinations": combinations}

    # Steps 1 and 2.
    check("not a shard", [a1, b"hello", a2], no("not_shard", position=1))
    check("another version, then not a shard", [a1, v2, b"x"], no("version", position=1, version=2))
    check("not a shard, then another version", [b"x", v2], no("not_shard", position=0))
    check("not a shard, after a damaged file", [broken, a1, b"x"], no("not_shard", position=2))
    check("damaged files", [a1, broken, cut], no("damaged", damaged=[1, 2]))
    check("a damaged file left out", [a1, broken, a3], yes([0, 2], [], skipped=[1]), skip=True)
    check("every file damaged and left out", [broken, cut],
          no("too_few", skipped=[0, 1], required=0, made=0, numbers=0), skip=True)
    check("too few left", [a1, broken], no("too_few", skipped=[1], required=2, made=3, numbers=1), skip=True)
    check("nothing damaged, with --skip-damaged", [a1, a2], yes([0, 1], []), skip=True)

    # Step 3.
    other = make_set(s, "text", "", b"Hasta la vista, baby", 2, 3)
    check("different scrambles", [a1, other["files"][1]], no("mixed", skipped=[], first=0, other=1))
    check("different scrambles, after a damaged file left out", [broken, a1, other["files"][0]],
          no("mixed", skipped=[0], first=1, other=2), skip=True)
    conflicting = {}
    for field, k, n, hardware, size in (("flags", 2, 3, False, 20), ("k", 3, 3, True, 20), ("n", 2, 4, True, 20),
                                        ("k", 3, 4, True, 20), ("length", 2, 3, True, 5000)):
        c = make_set(s, "text", "", s.read(size), k, n, hardware=hardware, set_id=a["set"])
        conflicting.setdefault(field, c["files"][1])
        check("the same set ID, %d of %d, hardware %s, %d bytes" % (k, n, hardware, size), [a1, a2, c["files"][1]],
              no("conflict", skipped=[], first=0, other=2, field=field))
    # Each file is checked in turn, set ID first, then the other fields.
    check("a conflict, then a file of another scramble", [a1, conflicting["flags"], other["files"][0]],
          no("conflict", skipped=[], first=0, other=1, field="flags"))
    check("a file of another scramble, then a conflict", [a1, other["files"][0], conflicting["flags"]],
          no("mixed", skipped=[], first=0, other=1))

    # Steps 4 and 5.
    signed_again = changed(a1, HEADER + length + 32, s.read(16))
    data_changed = changed(a1, 40, bytes([a1[40] ^ 1]))
    check("one shard", [a1], no("too_few", skipped=[], required=2, made=3, numbers=1))
    check("a shard and a copy", [a1, a1], no("too_few", skipped=[], required=2, made=3, numbers=1))
    check("a shard and a copy with another naming check", [a1, signed_again],
          no("too_few", skipped=[], required=2, made=3, numbers=1))
    check("two different shards with the same number", [a1, data_changed],
          no("too_few", skipped=[], required=2, made=3, numbers=1))

    # Steps 6 to 8.
    def own_key_changed(f):
        return changed(f, HEADER + length, clear_top_bit(s.read(16)))

    check("no shard confirms", [own_key_changed(a1), own_key_changed(a2)],
          no("mismatch", skipped=[], tried=1, combinations=1))
    check("one shard of two confirms", [a1, own_key_changed(a2)],
          no("disagree", skipped=[], tried=1, combinations=1,
             rebuilds=[{"used": [0, 1], "confirmed": [0], "rejected": [1]}]))
    check("an exact copy is checked, and not named", [a1, a2, a2], yes([0, 1], []))
    check("a copy with another naming check is named", [a1, a2, changed(a2, HEADER + length + 32, s.read(16))],
          yes([0, 1], [2]))
    check("a copy with another own key must confirm too", [a1, a2, own_key_changed(a2)],
          no("disagree", skipped=[], tried=1, combinations=1,
             rebuilds=[{"used": [0, 1], "confirmed": [0, 1], "rejected": [2]}]))

    # Step 7: format errors, in blocks laid out by hand, whose shards are otherwise right.
    def fields(kind, name, content, c=None):
        return bytes([kind, len(name)]) + name + (len(content) if c is None else c).to_bytes(8, "little") + content

    end = 4096 - 48 * 3
    for what, f in (
            ("kind 0", fields(0, b"", b"hi")),
            ("kind 4", fields(4, b"", b"hi")),
            ("typed text with a name", fields(3, b"a", b"hi")),
            ("a file without a name", fields(1, b"", b"hi")),
            ("a folder named .", fields(2, b".", b"hi")),
            ("a file named ..", fields(1, b"..", b"hi")),
            ("a name with /", fields(1, b"a/b", b"hi")),
            ("a name with \\", fields(1, b"a\\b", b"hi")),
            ("a name with U+001F", fields(1, b"a\x1f", b"hi")),
            ("a name with U+007F", fields(1, b"a\x7f", b"hi")),
            ("a name with U+0080", fields(1, "a\u0080".encode("utf-8"), b"hi")),
            ("a name with U+009F", fields(1, "a\u009f".encode("utf-8"), b"hi")),
            ("a name that isn't UTF-8", fields(1, b"a\xff", b"hi")),
            ("a name with half of a UTF-16 pair", fields(1, b"a\xed\xa0\x80", b"hi")),
            ("a content length past the zero bytes", fields(3, b"", b"", c=end - 10 + 1)),
            ("a byte after the content that isn't 0", fields(3, b"", b"hi") + bytes(end - 13) + b"\x01")):
        files = custom_set(s, f)["files"]
        outcome, secret, _ = unscramble(files)
        expect(p, "a format error: " + what, (outcome, secret), ({"outcome": "refused", "error": "format", "skipped": []}, None))
    for what, f, want in (
            ("a content length that just fits", fields(3, b"", bytes(end - 10)), ("text", "", bytes(end - 10))),
            ("a name with U+0020 and U+00A0", fields(1, "  ".encode("utf-8"), b"hi"), ("file", "  ", b"hi")),
            ("a folder name of 255 bytes", fields(2, b"n" * 255, b""), ("folder", "n" * 255, b""))):
        files = custom_set(s, f)["files"]
        outcome, secret, _ = unscramble(files)
        expect(p, "no format error: " + what, (outcome.get("outcome"), outcome.get("named"), secret), ("accepted", [], want))


def test_rewritten_number(p):
    """A shard rewritten under another holder's number, with its checksum computed
    again, is refused, and no honest shard is named."""
    s = Stream("rewritten number")
    a = make_set(s, "file", "notes.txt", b"I'll be back.\n", 3, 5)
    f = a["files"]
    as_4 = changed(f[4], 8, b"\x04")
    as_4_data = changed(as_4, HEADER, s.read(64))
    for what, files in (
            ("with all five", [f[0], f[1], f[2], f[3], as_4]),
            ("first, with shards 1 to 3", [as_4, f[0], f[1], f[2]]),
            ("in place of shard 4, with shards 1 and 2", [f[0], f[1], as_4]),
            ("in place of shard 4, with shards 1 and 3", [f[0], as_4, f[2]]),
            ("with its shard bytes changed too, with all five", [f[0], f[1], f[2], f[3], as_4_data]),
            ("with its shard bytes changed too, with shards 1 and 2", [f[0], f[1], as_4_data])):
        what = "3 of 5, shard 5 rewritten as shard 4, " + what
        expect_refused(p, what, run(p, what, a, files))
    b = make_set(s, "text", "", b"Hasta la vista, baby", 2, 2)
    what = "2 of 2, shard 2 rewritten as shard 1"
    expect_refused(p, what, run(p, what, b, [b["files"][0], changed(b["files"][1], 8, b"\x01")]), ("too_few",))
    c = make_set(s, "text", "", b"Hasta la vista, baby", 2, 3)
    what = "2 of 3, shard 3 rewritten as shard 2, with shard 1"
    expect_refused(p, what, run(p, what, c, [c["files"][0], changed(c["files"][2], 8, b"\x02")]))


def test_made_up(p):
    """k - 1 genuine shards and a made-up one, with an honest shard also given, are
    refused, also when the holders of the k - 1 redo their own checks, and the
    made-up shard's, to confirm the block rebuilt from their files."""
    s = Stream("made up")
    a = make_set(s, "text", "", b"Hasta la vista, baby", 2, 3)
    f = a["files"]
    fake = made_up(s, 2, 3, 3, a["set"], a["length"])
    for what, files in (("first", [fake, f[0], f[1]]), ("second", [f[0], fake, f[1]]), ("last", [f[0], f[1], fake])):
        what = "2 of 3, shard 1 and a made-up shard 3, with honest shard 2, the made-up one " + what
        expect_refused(p, what, run(p, what, a, files))

    b = make_set(s, "file", "notes.txt", b"I'll be back.\n", 3, 5)
    g = b["files"]
    length = b["length"]
    fake = made_up(s, 3, 5, 4, b["set"], length)
    for what, files in (("with shard 3", [g[0], g[1], fake, g[2]]),
                        ("with shards 3 and 5", [g[0], g[1], fake, g[2], g[4]]),
                        ("first, with shard 3", [fake, g[0], g[1], g[2]])):
        what = "3 of 5, shards 1 and 2 and a made-up shard 4, " + what
        expect_refused(p, what, run(p, what, b, files))

    forged = rebuild([(1, g[0][HEADER:HEADER + length]), (2, g[1][HEADER:HEADER + length]),
                      (4, fake[HEADER:HEADER + length])])
    redone = [checks_redone(x, forged, 5) for x in (g[0], g[1], fake)]
    what = "3 of 5, shards 1 and 2 and a made-up shard 4, all with checks redone for their rebuild, with shard 3"
    outcome = run(p, what, b, redone + [g[2]])
    expect_refused(p, what, outcome, ("disagree",))
    expect(p, what + ": the first rebuild, which shard 3 alone rejects", (outcome.get("rebuilds") or [None])[0],
           {"used": [0, 1, 2], "confirmed": [0, 1, 2], "rejected": [3]})
    what = "the same, with shards 3 and 5"
    expect_refused(p, what, run(p, what, b, redone + [g[2], g[4]]), ("disagree",))


def test_no_anchor(p):
    """Section 4.4, What format 3 does not protect: if the attacker has read every
    shard given, they can make shards for another file that unscramble accepts.
    With one shard given that they haven't read, unscramble refuses."""
    s = Stream("no anchor")
    a = make_set(s, "file", "notes.txt", b"I'll be back.\n", 3, 5)
    f = a["files"]
    length, n = a["length"], 5
    # Having read shards 1 to 3, the attacker knows the block, with its naming
    # keys and check pads, and the own keys of those three.
    block = rebuild([(j, f[j - 1][HEADER:HEADER + length]) for j in (1, 2, 3)])
    other = b"I'll be gone.\n"
    new_block = lay_out_block("file", b"notes.txt", other, n, bytes(block[length - 48 * n:length - 16 * n]),
                              bytes(block[length - 16 * n:]))
    own = [f[j][HEADER + length:HEADER + length + 16] for j in range(3)] + [clear_top_bit(s.read(16)) for _ in range(2)]
    forged = make_shards(new_block, 3, n, a["set"], True, s.read(2 * length), own)["files"][:3]
    outcome, secret, _ = unscramble(forged)
    expect(p, "no anchor: shards 1 to 3, all read and replaced, are accepted with the other file",
           (outcome, secret),
           ({"outcome": "accepted", "skipped": [], "used": [0, 1, 2], "named": [], "tried": 1, "combinations": 1},
            ("file", "notes.txt", other)))
    for what, files in (("shard 4 unread, given last", forged + [f[3]]),
                        ("shard 4 unread, given first", [f[3]] + forged),
                        ("shards 4 and 5 unread", forged + [f[3], f[4]])):
        what = "an anchor: shards 1 to 3 replaced, with " + what
        expect_refused(p, what, run(p, what, a, files))


def test_cancelling(p):
    """Two shards changed so that the changes cancel in the rebuild from them: the
    true file, with exactly those two named."""
    s = Stream("cancelling")
    a = make_set(s, "text", "", b"Hasta la vista, baby", 2, 2)
    one, two = cancelled(s, a["files"][0], a["files"][1], [1, 2], a["length"])
    want = {"outcome": "accepted", "skipped": [], "used": [0, 1], "named": [0, 1], "tried": 1, "combinations": 1}
    expect(p, "2 of 2, both changed", run(p, "2 of 2", a, [one, two]), want)
    expect(p, "2 of 2, both changed, given the other way round", run(p, "2 of 2", a, [two, one]), want)

    b = make_set(s, "file", "notes.txt", b"I'll be back.\n", 3, 5)
    g = b["files"]
    one, two = cancelled(s, g[0], g[1], [1, 2, 3], b["length"])
    expect(p, "3 of 5, shards 1 and 2 changed, all five given", run(p, "3 of 5", b, [one, two, g[2], g[3], g[4]]),
           {"outcome": "accepted", "skipped": [], "used": [0, 1, 2], "named": [0, 1], "tried": 1, "combinations": 10})
    four, five = cancelled(s, g[3], g[4], [4, 5, 3], b["length"])
    expect(p, "3 of 5, shards 4 and 5 changed, given with shard 3", run(p, "3 of 5", b, [g[2], four, five]),
           {"outcome": "accepted", "skipped": [], "used": [0, 1, 2], "named": [1, 2], "tried": 1, "combinations": 1})


def test_order(p):
    """Section 10, The order of combinations, how they are counted, and the limit
    of 1,000 rebuilds."""
    expect(p, "the white paper's example: four candidates, k = 2",
           list(combinations_in_order([0, 1, 2, 3], {0: 1, 1: 2, 2: 3, 3: 4}, 2)),
           [(0, 1), (0, 2), (1, 2), (0, 3), (1, 3), (2, 3)])
    s = Stream("order")
    for t in range(60):
        size, k = 1 + s.below(9), 2 + s.below(3)
        positions = sorted(s.shuffle(range(12))[:size])
        number = {q: 1 + s.below(5) for q in positions}
        want = sorted((c for c in itertools.combinations(positions, k) if len({number[q] for q in c}) == k),
                      key=lambda c: c[::-1])
        expect(p, "order, case %d: %s, k = %d" % (t, number, k), list(combinations_in_order(positions, number, k)), want)
        expect(p, "count, case %d" % t, count_combinations([number[q] for q in positions], k), capped(len(want)))
    expect(p, "count of 6 of 14", count_combinations(list(range(1, 15)), 6), 1001)
    expect(p, "count of 2 of 14", count_combinations(list(range(1, 15)), 2), 91)

    a = make_set(s, "text", "", b"Hasta la vista, baby", 6, 14)
    f = a["files"]
    bad = changed(f[0], HEADER + 5, bytes([f[0][HEADER + 5] ^ 0x40]))
    what = "6 of 14, shard 1 changed and given first: accepted at the 7th rebuild"
    expect(p, what, run(p, what, a, [bad] + f[1:]),
           {"outcome": "accepted", "skipped": [], "used": [1, 2, 3, 4, 5, 6], "named": [0], "tried": 7,
            "combinations": 1001})

    c = make_set(s, "text", "", b"Hasta la vista, baby", 5, 13)
    files = [made_up(s, 5, 13, 1, c["set"], c["length"])] + c["files"]
    what = "5 of 13, with a made-up shard 1 first: refused after 1,000 rebuilds"
    outcome = run(p, what, c, files)
    expect(p, what, {key: outcome.get(key) for key in ("outcome", "error", "tried", "combinations")},
           {"outcome": "refused", "error": "disagree", "tried": 1000, "combinations": 1001})
    listed = outcome.get("rebuilds", [])
    expect(p, what + ": 4 rebuilds listed, each with every file once, and rejected by the made-up shard",
           [(sorted(r["confirmed"] + r["rejected"]), r["rejected"][:1]) for r in listed],
           [(list(range(14)), [0])] * 4)


def test_bit_flips(p):
    """Single bit flips anywhere in a file, with its checksum kept or computed
    again: never another file, and never an honest shard named or blamed."""
    s = Stream("bit flips")
    sets = (make_set(s, "text", "", b"Hasta la vista, baby", 2, 3),
            make_set(s, "file", "notes.txt", b"I'll be back.\n", 3, 4))
    seen = set()
    for t in range(200):
        made = sets[t % 2]
        files = list(made["files"])
        j = s.below(len(files))
        offset, bit = s.below(len(files[j])), 1 << s.below(8)
        files[j] = changed(files[j], offset, bytes([files[j][offset] ^ bit]), checksum=bool(s.below(2)))
        outcome = run(p, "bit flip %d: byte %d of shard %d" % (t, offset, j + 1), made, files)
        seen.add(outcome["outcome"])
    expect(p, "both accepted and refused outcomes seen", sorted(seen), ["accepted", "refused"])


SELF_TESTS = (
    ("known answers from the white paper", test_known_answers),
    ("honest shards rebuild the file, in any order and with copies", test_round_trips),
    ("reading a shard file: every refusal", test_reading),
    ("unscramble: every refusal, with what it reports", test_refusals),
    ("a shard rewritten under another holder's number is refused", test_rewritten_number),
    ("k - 1 shards and a made-up one, with an honest shard, are refused", test_made_up),
    ("no anchor: accepted, as section 4.4 says; with an anchor, refused", test_no_anchor),
    ("two changes that cancel: the true file, with exactly those shards named", test_cancelling),
    ("the order of combinations, and the limit of 1,000 rebuilds", test_order),
    ("single bit flips: never another file, never an honest shard named", test_bit_flips),
)


def self_test():
    failed = 0
    for name, test in SELF_TESTS:
        problems = []
        try:
            test(problems)
        except Exception:  # a mistake here or in what it checks: report it with the rest
            problems.append("stopped with an error:\n" + traceback.format_exc())
        print(("ok    " if not problems else "FAIL  ") + name)
        for problem in problems:
            print("      " + problem.replace("\n", "\n      "))
        failed += bool(problems)
    if failed:
        print("%d of %d self-tests failed" % (failed, len(SELF_TESTS)))
        return 1
    print("All %d self-tests passed, using this script alone." % len(SELF_TESTS))
    return 0


USAGE = """usage: python3 -I scripts/check_shard_vectors.py [path/to/vectors.json]
       python3 -I scripts/check_shard_vectors.py --self-test"""


def main(args):
    if args == ["--self-test"]:
        return self_test()
    if len(args) > 1 or (args and args[0].startswith("-")):
        print(USAGE, file=sys.stderr)
        return 2
    return check_vectors(Path(args[0]) if args else DEFAULT, paper=not args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
