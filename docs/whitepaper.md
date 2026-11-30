# openxor white paper

**Draft 0.5 · 30 November 2026 · Jamieson O'Reilly**

> **Status.** This is a design draft for review. openxor is being built to this specification in its [GitHub repository](https://github.com/orlyjamie/openxor). At Draft 0.5, the one-time MAC, the message format, the vault, hardware randomness, the health tests and the commands `generate`, `open`, `send`, `receive`, `status`, `forget`, `scramble`, `unscramble` and `selftest` exist, along with the interactive menu, the emergency wipe, shards made from hardware randomness, the test vectors in appendix A and the release workflow. openxor writes and reads shard format 3 (sections 4.4 and 10), whose security argument has not been reviewed outside the project. The first release is still in progress. Nothing has been audited, and every format below may change before version 1.0. Changes are listed in the change log at the end. Where the draft makes a choice that is not settled, it says so and lists the question under [Open questions](#open-questions).

## Contents

- [1. Summary](#1-summary)
- [2. Goals and non-goals](#2-goals-and-non-goals)
- [3. Threat model](#3-threat-model)
- [4. Building blocks](#4-building-blocks)
- [5. Randomness](#5-randomness)
- [6. Vaults, containers and pads](#6-vaults-containers-and-pads)
- [7. The message format](#7-the-message-format)
- [8. Procedures](#8-procedures)
- [9. Erasing](#9-erasing)
- [10. Scrambling files for storage](#10-scrambling-files-for-storage)
- [11. What survives P = NP, layer by layer](#11-what-survives-p--np-layer-by-layer)
- [12. Comparison with existing tools](#12-comparison-with-existing-tools)
- [13. Build and release integrity](#13-build-and-release-integrity)
- [14. Limits](#14-limits)
- [Open questions](#open-questions)
- [Appendix A. Test vectors](#appendix-a-test-vectors)
- [References](#references)
- [Change log](#change-log)

## 1. Summary

openxor is a command-line toolkit and Go library for information-theoretically secure cryptography. Two people share a pad: a large file of random bytes. Each message is encrypted by combining it with unused pad bytes (XOR) and authenticated with a one-time polynomial MAC keyed by further unused pad bytes. Both sides erase the pad bytes once they are used.

Because no part of a message's protection relies on a problem being hard to solve, an attacker who records the encrypted messages learns nothing from them however much computing power they have, now or later. That includes a fast algorithm following a proof that P = NP, and algorithms no one has thought of yet. This is a proof (Shannon 1949), not an assumption about attackers; it holds as long as its conditions do: the pad is truly random, every pad byte is used only once, and the pad stays secret.

The cost is key distribution. The pad must reach the other person physically, on a drive or as a file, and it is used up at one byte per byte sent. openxor makes that practical: it generates pads from hardware randomness, keeps them in locked vaults on removable drives, and handles the bookkeeping so that pad bytes are never used twice.

openxor also provides threshold secret sharing (k of n), for keeping a file in several places so that it stays secret without any computational assumption.

## 2. Goals and non-goals

### Goals

1. **Confidentiality in transit against unbounded attackers.** An attacker who records every message, forever, and has unlimited computation, learns nothing about message contents beyond their rounded length.
2. **Integrity in transit against unbounded attackers.** Any change to a message is detected, except with a probability that can be stated and is negligible.
3. **No pad byte is ever used twice,** by either party, even after crashes, interrupted writes or messages arriving out of order.
4. **Erasure after use.** Once a message has been sent and read, the pad bytes that protected it exist nowhere, so the message can never be decrypted again, even by its sender or recipient.
5. **No network code.** openxor never opens a network connection. Users carry the encrypted messages over whatever channel they like.
6. **Portable.** One static binary for macOS, Windows and Linux, which can run from the drive holding the vault.
7. **Storage without computational assumptions,** using threshold secret sharing.

### Non-goals

- **Hiding who is communicating, when, or roughly how much.** openxor rounds message lengths but does not hide that messages exist.
- **Protecting a compromised computer.** Malware on either computer can read messages as they are typed or displayed.
- **Protecting stored pads against unbounded attackers.** The lock on a vault is ordinary encryption (section 6.4). It stops someone who finds a drive today, not someone who copies it and later has a fast P = NP method.
- **Exchanging pads over a network.** No protocol can create an information-theoretically secure shared key over a channel the attacker can record without some prior shared secret of at least the same size (Maurer 1993). openxor does not pretend otherwise (section 8.3).
- **Group messaging.** Groups are made of pairs, each with its own pads.

## 3. Threat model

### The attacker can

- record all network traffic between the two parties, indefinitely, and analyse it later with unlimited computation, including quantum computers and a fast P = NP algorithm;
- change, delay, reorder, replay, drop and inject messages;
- intercept a drive or vault file in transit, and copy it (detectably, if a tamper-evident bag is used and checked; undetectably, for a file sent over a network);
- steal a drive or a computer;
- see the length and timing of every message.

### The attacker cannot (assumptions)

- predict the output of at least one of the hardware randomness sources used to make the pad, or the shards, better than openxor assumes (section 5.7);
- copy a pad during delivery without it being noticed, for pads delivered by hand or in a checked tamper-evident bag;
- run code on either party's computer while it is in use.

### Out of scope

Malware and compromised hardware on the endpoints, electromagnetic and acoustic side channels, coercion of a party (beyond the emergency wipe in section 8.8), and a contact who deliberately leaks messages.

## 4. Building blocks

### 4.1 One-time pad

To encrypt a message `m` of `n` bytes, openxor takes `n` unused pad bytes `k` and computes `c = m XOR k`. To decrypt, the recipient computes `m = c XOR k` with their identical copy of `k`.

If `k` is uniformly random, at least as long as `m`, and never used for anything else, then `c` is statistically independent of `m`: every message of length `n` is equally likely given `c` (Shannon 1949). No amount of computation changes this, because there is nothing to compute: the information is not in `c`.

The conditions are strict. Reusing any pad byte leaks the XOR of two plaintexts, which is how the Venona project read Soviet traffic. Pad bytes that are not truly random, such as the output of a deterministic generator, reduce the scheme to the security of that generator (section 5).

### 4.2 One-time authentication

Encryption alone does not stop an attacker flipping bits in `c`. openxor authenticates every message with a Wegman–Carter one-time MAC (Wegman and Carter 1981): a polynomial hash over the prime field `p = 2^127 − 1`, keyed with fresh pad bytes and never reused.

**Key.** 32 unused pad bytes, split into two 16-byte little-endian integers. The top bit of each is cleared, giving `r` and `s`, each in `[0, 2^127)`. A value equal to `p` is reduced to 0; this changes the distribution by at most 2^−127.

**Input encoding.** The authenticated data `A` (section 7.1) is split into 15-byte blocks, the last possibly shorter. Each block `b` of length `ℓ` becomes the integer `B = LE(b) + 2^(8ℓ)` (the block followed by a 0x01 byte, read little-endian), so `B < 2^121 < p` and different inputs give different polynomials. This is the same encoding Poly1305 uses (Bernstein 2005), with 15-byte blocks to fit the smaller prime.

**Tag.** For blocks `B1 … BL`:

```
h   = (B1·r^L + B2·r^(L−1) + … + BL·r) mod p
tag = (h + s) mod p,  written as 16 bytes little-endian
```

**Security.** For any two distinct inputs of at most `L` blocks, the probability over `r` that their hashes collide, or differ by any fixed value, is at most `(L + 1) / 2^127`. Their difference is a polynomial in `r` of degree at most `L`, with no constant term, and it isn't zero, because different inputs give different polynomials. So it takes any one value at no more than `L` values of `r`. Each value of `r` has probability `1 / 2^127`, except 0, which has `2 / 2^127`, because both 0 and `p` are read as 0, so those values of `r` have probability at most `(L + 1) / 2^127` in all. An attacker who sees one tagged message and submits one forgery succeeds with probability at most `(L + 2) / 2^127`, whatever their computing power. The extra `1 / 2^127` is for `s`, which is 0 twice as often as any other value, for the same reason: apart from that case, `s` is uniform modulo `p`, so the tag says nothing about `r`. A 100 MB file is about 7 million blocks, giving at most about 2^−104 per attempt. Tags are compared in constant time. Drafts before 0.5 gave `L / p` for both bounds, which is very slightly too small.

### 4.3 Threshold secret sharing

For storage, openxor scrambles a file into `n` shards so that any `k` rebuild it and any `k − 1` reveal nothing about it (Shamir 1979). Each byte is shared independently with a random polynomial of degree `k − 1` over GF(2^8), so `n` is at most 255. The same arithmetic is used for every `k` and `n`, including the default of two shards with both required: each shard on its own is uniformly random, as it would be with XOR against a random file. `k` must be at least 2, because with `k` = 1 every shard would be a plain copy of the file. Multiplication and inversion in GF(2^8) run in constant time, without lookup tables indexed by secret bytes. As with a pad, this holds only if the random coefficients are truly random, so openxor makes them from hardware randomness, as it makes pads (section 5). Section 10 describes the shard format, and section 4.4 how shard format 3 checks that nobody holding shards changed what is rebuilt.

### 4.4 Checking shards with one-time MACs

**Not yet reviewed outside the project.** openxor writes and reads shard format 3, as this subsection and section 10 describe it. Nobody outside the project has checked the arguments below. The claims an outside cryptographer should check are listed at the end of this subsection.

**The problem.** As reported in issue 16, shard format 2 keeps a file secret but doesn't stop people who hold shards from changing what is rebuilt (section 10). Its only check is a SHA-256 fingerprint inside the shared block. The fingerprint has no secret in it, so whoever controls what a rebuild gives can make a matching one.

**The idea.** Format 3 gives every shard its own one-time MAC key (section 4.2), `r_j`, which is kept in that shard's file and nowhere else. Scramble uses it to compute `τ_j`, a check of the shared block, with a pad `s_j` that is kept inside the block. A shard on its own can't tell whether a block is right: only a rebuilt block, together with the shard's own key, can. `unscramble` accepts a rebuilt block only if every shard given confirms it with its own key. Someone who has never read a shard can make it confirm a wrong block only by guessing its key, with a chance that the bounds below put at about 2^−63 or less. So if one of the shards you give reached you without anyone else reading it, the people holding the others can get a different file accepted only with that tiny chance. A second key for each shard, `K_j`, kept inside the block, lets `unscramble` say which shards aren't as scramble made them, after it has accepted a rebuild.

**Notation.** `a ‖ b` is `a` followed by `b`, and `B[i : j]` is bytes `i` to `j − 1` of `B`. `MAC(X, key)` is the one-time MAC of section 4.2 of the byte string `X`, under a 32-byte key whose first 16 bytes give `r` and last 16 give `s`. `h(X, r)` is its hash part, so `MAC(X, key) = (h(X, r) + s) mod p`, written as 16 bytes little-endian. For shard number `j`: `H_j` is its 33-byte header, `data_j` its `L` shard bytes, `B` the shared block of `L` bytes, and `M = B[0 : L − 16n]`, the block without the pads at its end. Section 10 gives every offset. Then:

```
τ_j = MAC(H_j ‖ M, r_j ‖ s_j)
σ_j = MAC(H_j ‖ data_j ‖ r_j ‖ τ_j, K_j)
```

Each key makes one tag only. `s_j` and `K_j` are inside the block, so shard `j`'s file holds only its share of them, which on its own says nothing about them.

**Threat model.** Scramble ran as section 10 says, on a computer the attacker doesn't control, with hardware randomness. After that, the attacker has unlimited computing power. They may know, or have chosen, what was scrambled. They may read any shard file, except the last 80 bytes of the anchor (below). They may change, replace, add, remove or reorder any of the files given to `unscramble`, except the anchor. And they see what `unscramble` reports in each of `q` runs: whether it accepted or refused, which shards it named, and which shards confirmed which rebuild. They don't see inside the computer running `unscramble` while it runs (section 3).

**The anchor.** An anchor is a shard file given to `unscramble` exactly as scramble wrote it, whose last 80 bytes (`r_h`, `τ_h`, `σ_h` and the checksum) the attacker has never seen. Its header and shard bytes may have been seen: they say nothing about `r_h`. In practice, an anchor is a shard you kept yourself, that nobody else has read. `unscramble` doesn't need to know which shard it is, because every shard given must confirm. The last 80 bytes must stay unseen because `τ_h`, `σ_h` and the checksum are all computed from `r_h`, so someone with unlimited computing power who saw any of them, and knew the block, could work `r_h` out.

**Theorem 1 (integrity).** Take ideal randomness, and the attacker above. Let `ℓ = ⌈(33 + L − 16n) / 15⌉`, the number of 15-byte blocks in `H_j ‖ M`, and let `Q` be the number of rebuilds that `unscramble` checks in all the runs in which the anchor is given, at most 1,000 in each run. Then the chance that any of those runs accepts a rebuild whose content, kind, name or label differs from what scramble was given is at most `Q · (ℓ + 1) / 2^127`. With openxor's real randomness, add 2^−63 (see Randomness below).

Why it holds:

1. The anchor is given exactly as scramble wrote it, and `unscramble` refuses unless every file given has the same set ID, flags, `k`, `n` and `L` as the first (section 10). So every rebuild is `L` bytes long, and the label is the anchor's, which is the one scramble wrote.
2. Which rebuilds `unscramble` makes, and in what order, depends only on the headers, the shard bytes and the order of the files given, and on which files read as damaged, never on the anchor's `r_h`, `τ_h` or `σ_h`. A file's own `r`, `τ` and `σ` matter only through whether it reads as damaged, which with `--skip-damaged` leaves it out, and the anchor, being unchanged, never does. Nothing else it reports depends on the anchor's `r_h` either, until the anchor confirms a wrong rebuild. Until then: the anchor always reads as undamaged, because it is unchanged; it confirms a rebuild `B′` exactly when `M′ = M` and its pad in `B′` gives the same `s` as `s_h`; and its `σ` check, made only after a rebuild with `M′ = M` is accepted, always passes, because the anchor is unchanged and so is its naming key, which is part of `M`.
3. Take one rebuild `B′` with `M′ ≠ M`. The anchor confirms it only if `h(H_h ‖ M′, r_h) − h(H_h ‖ M, r_h) = s_h − s′_h (mod p)`, where `s′_h` is its pad in `B′`. The left side is a polynomial in `r_h` of degree at most `ℓ` with no constant term. It isn't zero, because different inputs give different polynomials (section 4.2). The right side doesn't depend on `r_h`: the attacker may know it, or even choose it.
4. Such an equation holds for at most `ℓ` values of `r_h`. `r_h` is uniform on `[0, 2^127)`, except that `p` is read as 0, so 0 is twice as likely as any other value. 0 is a solution only if the right side is 0, and then at most `ℓ − 1` other values are. Either way the chance is at most `(ℓ + 1) / 2^127`.
5. Fix everything except `r_h`, and imagine the anchor refuses every wrong rebuild. Then the runs, and the rebuilds they check, are fixed: a list of at most `Q` rebuilds. The real runs follow this list until the anchor first confirms a wrong rebuild. So the chance that it ever does is at most the sum over the list of the chance in step 4, which is `Q · (ℓ + 1) / 2^127`.
6. If the anchor never confirms a wrong rebuild, every rebuild `unscramble` accepts has `M′ = M`. The kind, name and content are read from `M′`, so they are right.

**Theorem 2 (naming).** Suppose `unscramble` accepts a rebuild with `M′ = M`, which Theorem 1 makes all but certain when an anchor is given. Then a file given exactly as scramble wrote it is never named, because `σ_j` covers its first `65 + L` bytes under `K_j`, which the rebuild holds unchanged. A file whose header, shard bytes, `r`, `τ` or `σ` differ from what scramble wrote is named, except with a chance of at most `(ℓ₂ + 2) / 2^127`, where `ℓ₂ = ⌈(65 + L) / 15⌉`, provided the attacker knows nothing about `K_j` except `σ_j`. That is the single-forgery bound of section 4.2, and the proviso holds in a first run if the attacker has seen the shard bytes of fewer than `k` shards and no rebuilt block. Over several runs it isn't proven: what `unscramble` reports depends on the block, naming keys included, so someone who changes shards and watches the results may learn something about them. Naming helps to find a bad shard. Theorem 1, which is what protects the file, doesn't depend on it.

**Theorem 3 (secrecy).** Take ideal randomness. Any `k − 1` shard files of one scramble, everything after their shard bytes included, are within statistical distance `2(k − 1) · 2^−127` of something that is the same for every content that gives the same block length. With openxor's real randomness, add the extractor's distance for every block the scramble read (section 5.4), as for format 2. Why: their shard bytes are `k − 1` shares of `B`, which say nothing about `B` (section 4.3), so the pads `s` and the naming keys `K` stay uniform and unknown. Each `τ_j` is a hash plus the pad `s_j`, and each `σ_j` is a hash plus the second half of `K_j`. A uniform 16-byte value with its top bit cleared and `p` read as 0 is within `2^−127` of uniform modulo `p`, so each of these `2(k − 1)` tags is within `2^−127` of uniform and independent of everything else the files hold. This is why both pads live inside the block. If `s_j` were in shard `j`'s own file, its holder could compute `τ_j − s_j = h(H_j ‖ M, r_j)`, which depends on the content. Theorem 3 is about the shard files alone, not about someone who also sees what `unscramble` reports on shards they changed (see below).

**Randomness.** The theorems assume ideal randomness. openxor's comes from hardware noise, extracted in blocks (section 5.4) of 240 bytes for timing jitter and 496 bytes for a noise instruction or a USB generator, and mixed by XOR with the other sources and the operating system's generator (section 5.5). Theorem 1 needs only the anchor's `r_h` to be uniform and independent of everything else. Scramble reads the own keys `r` last, after `K`, `s` and every coefficient, and `r_h` is 16 bytes, so it comes from at most two blocks of each source. If both of those blocks of one source are each within 2^−64 of uniform given everything else, `r_h` is within `2 · 2^−64 = 2^−63` of ideal, which is what Theorem 1 adds. Theorems 2 and 3 rest on `K`, `s` and the coefficients too, so they add the extractor's distance for every block the scramble read.

This needs more than section 5.4 states. There, each raw block must have its credited min-entropy given everything before it. Here, the raw blocks that `r_h` comes from must have it given every other raw block of every source and the operating system's bytes, including blocks collected after them. Two things make the difference matter. openxor's workers fill blocks at the same time, so the order in which blocks are used isn't the order in which they were collected. And `K`, `s` and the coefficients, which an attacker holding `k` shards can work out, come from the same streams. openxor stops a scramble when a health test fails, rather than dropping the bytes and going on, so shards that exist passed every test. That changes the chance of any event by a factor of at most `1 / (1 − f)`, where `f`, the chance that working randomness fails a test, is tiny (section 5.3). This assumption has been checked only by reading openxor's code.

**Bounds.** The Theorem 1 column is `Q · (ℓ + 1) / 2^127` for one run; the last column adds 2^−63. A 100 MB file here is 100,000,000 bytes. Shard file sizes in brackets are format 2's. Extra randomness is what format 3 needs beyond format 2.

| Case | `L` | Shard file | Extra randomness | `ℓ` | Rebuilds checked | Theorem 1, ideal | With real randomness |
|---|---|---|---|---|---|---|---|
| 2 of 2, typed secret, both given | 4,096 | 4,209 bytes (4,161) | 128 bytes | 274 | 1 | 2^−118.9 | about 2^−63 |
| 3 of 5, 100 MB file, 3 given | 100,663,296 | 100,663,409 bytes (100,663,361) | 320 bytes | 6,710,884 | 1 | 2^−104.3 | about 2^−63 |
| the same, all 5 given | 100,663,296 | the same | 320 bytes | 6,710,884 | up to 10 | 2^−101.0 | about 2^−63 |
| the same, at the limit of 1,000 rebuilds | 100,663,296 | the same | 320 bytes | 6,710,884 | 1,000 | 2^−94.4 | about 2^−63 |
| 128 of 255, typed secret, more than 1,000 combinations | 12,288 | 12,401 bytes (4,161) | 1,056,704 bytes | 550 | 1,000 | 2^−107.9 | about 2^−63 |

For several runs, `Q` adds up over all of them: 1,000 runs at the limit in the 100 MB case give 2^−84.4 ideally, still far below 2^−63. Other costs: when the block length `L` is the same as in format 2, every shard file is 48 bytes longer than in format 2, and scramble needs `64n` more random bytes, which takes a moment, so the long wait for hardware randomness for big files doesn't change. The `48n` bytes of naming keys and check pads can make `L` longer than in format 2, as in the last row of the table. Then each shard file is also longer by that much, and scramble needs `k − 1` more random bytes for each extra byte of `L`. A typed secret fits in a 4,096-byte block if it is at most `4,086 − 48n` bytes, which is 3,990 with two shards and 3,846 with five, and from 86 shards on even an empty secret needs a bigger block. The extra work is two MACs for each shard at scramble, one of the block and one of the shard file, and at `unscramble` one MAC for each file given for each rebuild, plus one for each file to name. Section 10 gives measured times for scramble and unscramble, these checks included.

**Why an anchor is needed.** Suppose the attacker has read every shard you give and has the shard bytes of `k` of them. Then they know the whole block and every `r_j` and `τ_j`. With that, they can make a different file that every one of those shards confirms, or simply make a complete new set of shards with the same set ID. No `unscramble` that keeps no secret of its own can tell such shards from real ones. So no shard format can do without a shard the attacker hasn't read. Format 3 needs just one, and doesn't need to be told which.

**What format 3 does not protect:**

- **No anchor.** If every shard you give was read by the attacker or came from them, nothing protects the rebuilt file.
- **Refusals.** One made-up or changed shard can be enough to make `unscramble` refuse: it never guesses which shard is bad. A changed shard doesn't always cause a refusal: if every shard given still confirms a rebuild, `unscramble` accepts it, and names any shard whose naming check fails (Theorem 2). With an anchor it never accepts a wrong file, but it may not rebuild the right one. Try other shards if you have them, and keep in any shard nobody else could have read.
- **A changed anchor.** Theorem 1 doesn't cover an anchor that was changed. Such a change does show: the anchor's checksum covers `r_h` and `τ_h`, which whoever changed it never saw, so it reads as damaged, and `unscramble` refuses damaged shards unless told otherwise. That step rests on SHA-256, not on a proof. With `--skip-damaged` the damaged anchor is left out, and the check rests on the other shards.
- **An older set.** Given only shards of an older scramble, `unscramble` rebuilds the older file. Shards of different scrambles are refused together, so giving one current shard prevents this.
- **Whoever runs `unscramble`.** The computer that rebuilds sees the block, every `K` and `s`, and every shard given. Anyone who sees all that can make shards that later pass for those shards.
- **Standard randomness.** Shards labelled "standard randomness" have no proven integrity, just as they have no proven secrecy: someone who can solve for the generator's seed knows every `r`.
- **Many combinations.** `unscramble` tries at most 1,000. With many bad shards early in the list, it may give up although enough good ones were given. It still never accepts a wrong file because of this. Putting the shards you trust most first helps.
- **Naming over several runs, or when the attacker knows the block.** Theorem 2 covers one run, against an attacker who doesn't know `K_j`. Otherwise a changed shard may go unnamed, though the rebuilt file is still right by Theorem 1.
- **Secrecy from someone watching `unscramble`.** Someone who changes shards and sees whether `unscramble` accepts them, or which shards confirm which rebuild, can learn a little about the file from each run. Format 2 had the same limit.
- **Anything section 3 leaves out,** such as a compromised computer.

**For outside review.** These are the claims an outside cryptographer should check before format 3 is released:

1. **The bound.** For `r_h` uniform on `[0, 2^127)` with `p` read as 0, and rebuilds that don't depend on `r_h`, the anchor's check of any `M′ ≠ M` passes with chance at most `(ℓ + 1) / 2^127`, even though the attacker controls the pad `s′_h`. And section 4.2's bounds: `(L + 1) / 2^127` for a hash difference, and `(L + 2) / 2^127` for one forgery after seeing one tag, when both `r` and `s` read `p` as 0.
2. **Nothing depends on `r_h`.** Which rebuilds are tried, their order, and everything `unscramble` reports before the anchor first confirms a wrong rebuild, depend on no `r`, `τ` or `σ` of the anchor. Stopping at the first accepted rebuild leaks nothing more.
3. **Many runs.** Over all runs together, the chance is at most `Q · (ℓ + 1) / 2^127` (step 5 above).
4. **Secrecy.** Any `k − 1` whole shard files are within `2(k − 1) · 2^−127` of independent of the content, with both pads inside the block, and a variant with the pad in the shard's own file would leak.
5. **Naming.** After an accepted rebuild with `M′ = M`, an unchanged file always passes its `σ` check, and in one run a changed one passes with chance at most `(ℓ₂ + 2) / 2^127` when `K_j` is unknown. What can be said over many runs.
6. **Randomness.** That the anchor's `r_h` is within 2^−63 of ideal under the assumption above, given openxor's parallel workers, its health tests that stop a scramble, and XOR mixing; and whether the assumption is reasonable.
7. **The anchor.** That no `unscramble` that keeps no secret of its own can do without a shard the attacker hasn't seen. And whether the anchor can safely be allowed to have been changed, for example in its header or shard bytes, without resting on SHA-256. Leaving `r` and `τ` out of what `σ` and the checksum cover would be one way to try.
8. **Encoding.** That the encoding of section 4.2 gives different byte strings different polynomials, also when their lengths differ.
9. **Implementation.** That every file given is checked, damaged files are refused unless `--skip-damaged` is given, no `r`, `τ`, `σ`, `K`, `s` or rebuilt block is ever shown or logged, comparisons take the same time whatever the bytes, the Python checker is independent of the Go code, and what the command line and this paper say matches the theorems.

## 5. Randomness

The one-time pad is only as good as its randomness. A pad made by stretching a short seed with a deterministic generator is not a one-time pad: an attacker who can solve for the seed, which a fast P = NP algorithm could do given some known plaintext, recovers the whole pad. Every operating system's standard generator (`getrandom` on Linux, `BCryptGenRandom` on Windows, `SecRandomCopyBytes` on macOS) works this way. So openxor makes every pad byte, and every random byte of a set of shards (section 10), from physical noise that was never computed from anything, and uses the standard generator only as a backstop.

### 5.1 Sources

openxor uses every source it finds.

**1. Timing jitter, on every computer.** Each worker repeats a fixed piece of work: a chain of dependent loads and stores across 4 MiB of memory, mixed with arithmetic. It reads a clock after each repetition. How long the same work takes varies unpredictably, with cache and memory timing, interrupts, and the processor's clock and power management. The low 8 bits of each time difference are one raw sample.

- This follows the design of the jitterentropy library (Müller), with two differences. There is no hash-based conditioning, because the extractor in section 5.4 replaces it. There is no "loop shuffle", which varies the amount of work by earlier timings: that spreads the timings out without adding randomness, and so inflates the estimates in section 5.3.
- Each timing is counted in its clock's own ticks: the processor's time-stamp counter (`RDTSC`) on x86-64 Windows, the generic timer (`CNTVCT_EL0`) on Arm Linux, the system counter on Macs (Go's nanosecond readings turned back into the counter's ticks, which is exact), `QueryPerformanceCounter` (10 MHz) on Arm Windows, and Go's nanosecond clock on x86-64 Linux. Go's own clock on Windows moves only at each timer interrupt, which is far too coarse to see jitter.
- A clock that counts in nanoseconds more finely than it really ticks, such as Apple silicon's 24 MHz counter read through Go's clock, adds a nanosecond of rounding to some timings. That rounding is not noise and would raise the estimates in section 5.3, so openxor removes it.
- At start-up the work per sample is calibrated. It doubles until 16,384 timings from one worker reach 2 bits on both the most common value and the lag prediction estimates. Timings then spread over many ticks, even of a coarse clock, and don't simply repeat the one before.
- openxor runs one worker per processor core but one, up to eight.

**2. The processor's noise instruction,** where the processor has one and the operating system says so.

- `RDSEED` on Intel (since 2014) and AMD (since 2017) x86-64 processors.
- `RNDRRS` on Arm processors with FEAT_RNG, as reported by Linux's `rng` hardware capability or by Windows's record of `ID_AA64ISAR0_EL1` for every core.
- openxor never executes an instruction it hasn't been told is there, and asks again when the processor says no value is ready. Apple silicon Macs offer neither instruction.

**3. A USB hardware random number generator,** with `--rng PATH`: any device that appears as a device file, a serial port or a pipe (`/dev/ttyACM0`, `/dev/cu.usbmodem…`, `COM3`). It is read raw, with no drivers, and a serial port is first switched to raw 8-bit bytes. openxor refuses an ordinary file, which would give the same bytes every time it is read. If the device hasn't opened within 10 seconds, openxor stops before making anything and says why. On a Mac, give a serial port's `/dev/cu.*` name: opening it by its `/dev/tty.*` name waits for a signal that USB generators don't send.

### 5.2 How much randomness openxor counts

openxor credits each raw byte with a fixed, deliberately low min-entropy, and never extracts more than that.

| Source | Raw sample | Credited min-entropy | Needed at start-up |
|---|---|---|---|
| Timing jitter | low 8 bits of one timing | 1/2 bit | 1 bit |
| Processor noise instruction | one byte of output | 4 bits | 4 bits |
| USB generator | one byte | 2 bits | 2 bits |

- **Timing jitter** gets 1/2 bit because its samples are the least well understood. The estimates measure 2 to 8 bits per sample on the processors openxor is tested on, but they look only at the samples themselves. An attacker who knew the processor's state could predict more than the estimates suggest. Crediting a small fraction of what is measured leaves room for that.
- **The processor instructions** get half of what Intel, AMD and Arm specify. Their output has passed through the vendor's own conditioning (for Intel, AES-CBC-MAC), which openxor can't inspect, so openxor treats it as raw noise.
- **USB generators** get a quarter. Some whiten their output and some send raw noise, and openxor can't tell which.

### 5.3 Health tests

- **Every raw byte** passes the repetition count and adaptive proportion tests of NIST SP 800-90B, with cutoffs computed for the source's credited min-entropy H and a false alarm rate of 2^−64. The repetition count cutoff is 1 + ⌈64/H⌉: 129 equal samples in a row for jitter, 17 for an instruction, 33 for a USB generator. The adaptive proportion cutoff, over windows of 512 bytes, is the smallest count that working randomness reaches with probability at most 2^−64.
- **Every block of raw bytes** must have a most common value estimate (SP 800-90B section 6.3.1) of at least the credited rate.
- **At start-up,** every worker collects 16 KiB, which is then thrown away. The source is refused unless the smaller of the most common value and lag prediction (section 6.3.8) estimates reaches the level in the table. Timing jitter first tries again with twice the work per sample, up to a limit.
- **The standard generator, and every extracted byte,** pass the same two tests assuming full entropy: the same byte 9 times in a row fails, and so does a window's first byte coming 27 times in 512. For extracted bytes, this catches a fault in openxor itself.

A failure at any point stops `openxor generate` (section 8.1) or `openxor scramble` (section 10), and the bytes that failed are never used. These tests catch a source that has broken down, or that measures clearly below what openxor counts. They can't prove that its output is unpredictable.

### 5.4 Extraction

Raw noise isn't uniformly random, so openxor extracts it with a Toeplitz-matrix universal hash, which needs no computational assumption.

- A block of n raw bits x becomes m output bits y = T·x over GF(2).
- T is the m × n Toeplitz matrix T[i][j] = s[i − j + n − 1], made from n + m − 1 seed bits s. Bit i of a byte string is bit i mod 8 of byte ⌊i/8⌋.
- Toeplitz matrices form a universal hash family (Krawczyk 1994). So by the leftover hash lemma (Impagliazzo, Levin and Luby 1989): if a block has min-entropy at least k given everything before it, and the seed is independent of the noise, the output is within statistical distance 2^−(k−m)/2 of uniform, even to someone who knows the seed.
- openxor sets m to k − 128, rounded down to a multiple of 64. Each block is then within 2^−64 of uniform, and a 1 GB pad of about 4 million blocks is within 2^−42.

| Source | Block | Credited min-entropy | Output |
|---|---|---|---|
| Timing jitter | 4,096 samples (32,768 bits) | 2,048 bits | 1,920 bits |
| Processor noise instruction | 1,024 bytes (8,192 bits) | 4,096 bits | 3,968 bits |
| USB generator | 2,048 bytes (16,384 bits) | 4,096 bits | 3,968 bits |

The seed is drawn from the operating system's generator each time openxor starts a source. It needs no secrecy, only independence from the noise. Physical noise can't depend on the seed, and a fresh seed means even a device built to defeat one particular matrix can't know which matrix will be used. No hash function is used as the extractor. Known answers are in `internal/hwrand/testdata/toeplitz.json`, and `scripts/check_extractor.py` checks them with a second implementation.

### 5.5 Mixing

Each pad byte is the XOR of the extracted output of every hardware source and the operating system's generator:

```
pad = E1 XOR E2 XOR … XOR S
```

XOR with an independent value can't make uniform bytes less uniform. So the pad is uniformly random as long as any one input is, and `S` guards against a faulty or subverted hardware source.

The vault records "hardware randomness" for a pair of vaults only if at least one hardware source, credited as above, covered every pad byte. Generation stops at the first failure, so this holds whenever a pair is finished with any hardware source. Shards are mixed and labelled the same way, in a flags byte in every shard (section 10).

### 5.6 When there is no hardware source

If openxor finds no source it can use, `openxor generate` makes nothing unless the user adds `--standard-randomness`; the menu asks instead. Pads made that way come from the operating system's generator alone, through the full-entropy health tests. They are permanently labelled in the vault, and `openxor status` shows them as "standard randomness: not P = NP-proof". In practice this happens only if timing jitter is refused, and it works on every computer openxor is tested on.

`openxor scramble` works the same way. With no hardware source it makes nothing unless the user adds `--standard-randomness`, and the menu asks. The shards made that way are labelled in their headers, and `openxor unscramble` shows them as "standard randomness: not P = NP-proof" (section 10).

### 5.7 What you have to trust

A pad, or a set of shards, made with hardware randomness is P = NP-proof if all of these hold:

- **At least one hardware source has the min-entropy openxor credits it with,** given everything an attacker knows. The health tests and estimates can refuse a source that clearly falls short, but no test can prove this.
- **For timing jitter,** the processor's timing variations are unpredictable to the attacker. Someone running code on the computer while the pads or shards are made could watch or steer them. That is the compromised computer this paper already excludes (section 3).
- **For the noise instruction,** the processor vendor's design and manufacture. A subverted instruction could pass every test, which is why its output is always mixed in and never used alone.
- **For a USB generator,** the device.
- **The extractor's seed is independent of the noise.**
- **For shard format 3's check that shards weren't changed,** also the stronger form of the first point that section 4.4 gives: the blocks a shard's own key comes from have their min-entropy given every other block, not only the ones before them.
- **openxor does what this section says.** It is open source and builds reproducibly (section 13).

Not needed: the secrecy of the operating system's generator, any hash function, or any unproven mathematical problem. `openxor selftest` lists each source on the computer, whether it passed the health tests, its measured estimate and its speed.

## 6. Vaults, containers and pads

### 6.1 Terms

- **Pad:** a file of random bytes used for messages in one direction only.
- **Container:** the two pads that two people share, one for messages each sends to the other, plus the bookkeeping for both.
- **Vault:** a single locked file holding one person's containers. On a drive, the vault sits in the `openxor` folder next to copies of the program. Without a drive, it is a file in a folder of the user's choice.

Alice's vault holds, for each contact Bob, a container with `pad(Alice→Bob)` and `pad(Bob→Alice)`. Bob's vault holds the same two pads in his container for Alice. Each pad has exactly one sender, so the two parties never need to coordinate which bytes to use.

### 6.2 Bookkeeping

For each container, the vault records:

- the contact's name;
- a random 16-byte container ID;
- the size of each pad;
- **next send offset:** the first unused byte of the outgoing pad;
- **erased ranges** of the incoming pad: every byte range that has been read and erased;
- **provenance flags:** whether every pad byte included a hardware source, and how the other party's copy travelled (in person, by post, or over a network), as declared when the vault was opened.

### 6.3 File layout (proposed)

```
header        magic "OXV1", format version, flags,
              Argon2id parameters and 16-byte salt,
              wrapped vault key (two copies, see 8.8)
table A/B     two slots for the encrypted container table, each with a
              sequence number; the newer valid slot wins (crash safety)
pad chunks    pad bytes in 64 KiB chunks, each encrypted separately
```

Each pad chunk is encrypted with AES-256-GCM under the vault key, with a random 96-bit nonce stored next to it and the vault ID, container ID, pad ID and chunk index as associated data, so chunks cannot be swapped or moved without detection.

### 6.4 The lock

A random 32-byte **vault key** encrypts everything in the vault. The header stores the vault key encrypted (wrapped) under a key derived from the user's password with Argon2id (RFC 9106).

**Settings.** Every vault uses the same fixed settings: 256 MiB of memory, 3 passes and 4 lanes, so each password guess takes about a second on a typical laptop. Because the settings are fixed, a vault made on a fast computer opens on a slower one; this matters because one person usually makes both vaults.

- `openxor selftest` measures how long one unlock takes on the current computer. It marks that check as failed if the unlock takes longer than 5 seconds, saying that vaults will still open there, only slowly, or if the computer cannot spare the memory, in which case it does not try.
- `--harder` uses 1 GiB of memory and 4 passes, for people who accept slower unlocking in exchange for slower guessing. The settings are recorded in the vault header, so every computer that opens the vault uses them; before generating a pair of vaults with `--harder`, both people should run `openxor selftest --harder`.

At these settings, a thief guessing offline at one guess per second per computer needs about three hours to try the 10,000 most common passwords, and longer than any realistic attack to guess a six-word random password.

**This lock is ordinary, computational encryption.** It protects a lost or stolen drive against guessing today. It does not protect against an attacker who copies the vault and later has a fast P = NP method, because the encrypted pad together with any message sent with it gives such an attacker something to check guesses against. Section 11 states this layer by layer.

### 6.5 The pickup code

When one person makes both vaults, the other person is not there to choose a password. Their vault is locked with a **pickup code** instead: four words from the EFF long word list (7,776 words) and a two-digit number, about 58 bits, for example `maple orbit river stone 42`.

On first use, the recipient types the pickup code, chooses their own password, and openxor wraps the vault key under the new password and overwrites the old wrapped key. The pickup code then no longer opens the vault, and the person who made it never knows the new password.

The pickup code must travel separately from the vault (out loud, in a phone call), so that intercepting one does not give the other. Like the password, it is computational protection only.

### 6.6 One openxor at a time

While a vault is open, openxor holds an exclusive lock on its file: `flock` on macOS and Linux, and `LockFileEx` on Windows, on one byte far past the end of the file so that the header stays readable. A second openxor that tries to open the same vault is told it is open in another window, before any password is asked for, so two programs can't take the same pad bytes at once. The emergency wipe (section 8.8) doesn't wait for the lock. On a file system that can't lock files, such as some network shares, the vault opens without one, and that protection is lost.

## 7. The message format

### 7.1 Binary form

A message consumes `32 + B` bytes of the sender's outgoing pad, starting at offset `o`:

```
pad[o .. o+32)        one-time MAC key (r, s)
pad[o+32 .. o+32+B)   encryption bytes
```

`B` is a multiple of 16, so offsets stay 16-byte aligned. The message is:

| Field | Size | Contents |
|---|---|---|
| version | 1 | `0x01` |
| flags | 1 | bit 0: content is a file |
| offset | 6 | `o`, little-endian (pads up to 256 TiB) |
| ciphertext | B | padded plaintext XOR `pad[o+32 .. o+32+B)` |
| tag | 16 | one-time MAC (section 4.2) of version, flags, offset and ciphertext |

The **padded plaintext** is: a type byte (`0x01` for text, `0x02` for a file), the content length as 4 bytes little-endian, for files a name length byte and the file name (UTF-8, at most 255 bytes), then the content, then zero bytes up to `B`.

The message does not name its recipient or sender. The recipient's openxor checks the tag against each contact's incoming pad at offset `o`; only the right one verifies. This costs one MAC computation per contact.

### 7.2 Length rounding

Text up to 256 bytes is rounded up to a multiple of 16 bytes. Longer text and all files are rounded up with the Padmé scheme (Nikitin et al. 2019), which reveals at most O(log log n) bits of the length, then to a multiple of 16.

### 7.3 Encodings

- **One line,** for posts and chat: `oxr:` followed by the message in unpadded URL-safe Base64. A 280-character post holds a text message of up to about 170 characters. At a terminal on macOS or Linux, openxor reads a pasted message with the terminal's line mode switched off, so a line of any length arrives whole; in line mode, macOS keeps only about 1024 characters of a line and Linux about 4096.
- **Block,** for email and longer text: `-----BEGIN OPENXOR MESSAGE-----`, Base64 in 64-character lines, `-----END OPENXOR MESSAGE-----`.
- **File:** the binary message, saved with a neutral name such as `msg-0007.oxr`. The original file name travels inside the ciphertext.

### 7.4 What a message reveals

To anyone without the pad: the rounded length, and the offset. The offset reveals roughly how many bytes have been sent in that direction so far. See Open question 4.

## 8. Procedures

### 8.1 Generating a pair of vaults

`openxor generate` creates a pair of vaults holding matching pads: the user's own and one for their contact. If the user's vault already exists, the new pads are added to it alongside the pads for other contacts.

1. The user plugs in two drives, or names two vault files.
2. openxor checks every hardware randomness source (section 5) and says which it will use. Without `--size`, it picks a size that takes about 10 minutes, from a one-second trial of the sources together.
3. openxor creates or unlocks the user's own vault, and creates a vault for the contact locked with a new pickup code.
4. openxor generates two pads and writes them, chunk by chunk, to both vaults, showing progress and speed. Nothing is written to the computer's own disk.
5. openxor reads both vaults back and checks that the pads are identical, then copies the program onto the contact's drive.
6. openxor shows the pickup code once.

If anything fails, including a health test, openxor stops. It removes every vault file it created in that run: the contact's, and the user's own if that run created it. A vault of the user's that was there before keeps the contacts it had and is cut back to its old size. openxor says which files were removed and which were left as they were.

### 8.2 Delivering the contact's vault

- **In person:** hand over the drive; say the pickup code.
- **By post or courier:** seal the drive in a tamper-evident bag and record its serial number; send the pickup code and serial number by a different route. The recipient checks both before opening and does not use the drive if either is wrong.
- **Over a network** (for testing, or when the parties accept the risk): send the vault file; send the pickup code by a different route. On first use the recipient declares this, and the container is permanently flagged "travelled over a network: not P = NP-proof".

### 8.3 Why the first delivery cannot be done safely online

Any way of sending a pad over a network protects it with something smaller than the pad: a key exchange (broken by P = NP), a pre-shared passphrase (a few dozen bytes, which cannot protect a gigabyte against unbounded computation), or multi-party computation (which relies on public-key cryptography or on private channels that would already solve the problem). Splitting the pad across several services only raises the number of recordings an attacker needs. These options are not offered as P = NP-proof.

### 8.4 Sending

1. With `--out FILE`, openxor refuses a file that already exists, or can't be created, before any pad bytes are used.
2. openxor computes the padded plaintext and `B`.
3. In the vault, it advances the next send offset past `o + 32 + B` and writes the updated table (section 6.3). If openxor stops after this step, those bytes are lost, never reused.
4. It reads the pad bytes, computes the ciphertext and tag, and erases the pad bytes from the vault (section 9).
5. It outputs the message.

### 8.5 Receiving

1. openxor decodes the message and finds the container whose incoming pad verifies the tag at offset `o`. If none verifies, it reports a damaged or forged message and changes nothing, so a forger cannot use up pad bytes.
2. If any byte in `[o, o + 32 + B)` is in an erased range, it refuses the message as already read. This also prevents replays.
3. It decrypts in memory, records the range as erased, erases the pad bytes, and only then shows the message. The message stays in memory until the user closes it; it is not written to disk unless the user asks.

Messages may arrive in any order.

### 8.6 Status and renewal

`openxor status` shows, for each contact, how much of each pad is left and the provenance flags. openxor warns at 20% and 5% remaining. A new pad is a new container made the same way as the first.

### 8.7 Forgetting a contact

`openxor forget <name>` erases the container's pads and bookkeeping, after the vault is unlocked.

### 8.8 Emergency wipe

`openxor forget --no-preserve` destroys a vault without its password:

1. It runs only from an interactive terminal, typed in full; it is not in the menu and not in tab completion.
2. It names the drive or file it will wipe: the one given with `--vault FILE`, or, without it, the only vault in the current folder, or one the user picks from those there. Before going on, it checks that the file can be written to, so that a read-only drive is found before the user confirms, even in a practice run.
3. The user types three random words shown on screen.
4. A three-second countdown runs; any key cancels.
5. openxor overwrites both copies of the wrapped vault key and the Argon2id salt with random bytes, syncs, and reads them back to confirm they changed.

Without the vault key nothing in the vault can be decrypted. `--practice` performs every step except the overwrite, and says at the start and at the end that nothing was deleted. A copy of the vault made before the wipe is unaffected, and flash memory may keep an old copy of the header (section 9).

## 9. Erasing

**Pad bytes.** To erase a range, openxor decrypts the affected chunks, sets the range to zero, encrypts each chunk again under a new nonce, writes it in place and syncs.

**Limits on flash storage.** USB sticks, SSDs and SD cards move data internally for wear levelling, so an overwrite may leave the old encrypted chunk in a spare block that a forensics lab could read. That old chunk is still encrypted under the vault key, so recovering it also requires the password (or a fast P = NP method). Destroying old drives physically is the only complete answer. Open question 3 proposes per-chunk keys to narrow this.

**Memory.** openxor keeps pad bytes and plaintext in memory locked against swapping where the operating system allows (`mlock`, `VirtualLock`), disables core dumps, and zeroes buffers after use. Go's garbage collector can copy data it manages, so memory erasure is best effort; sensitive buffers are allocated outside the collector where possible.

**Disk hygiene.** openxor refuses to place a vault in a folder synced by iCloud, Dropbox, OneDrive or Google Drive, marks vault folders to be excluded from Time Machine and search indexing, and never writes plaintext or pad bytes to temporary files.

## 10. Scrambling files for storage

`openxor scramble` turns a file, a folder or a typed secret into **shards**; `openxor unscramble` rebuilds it from enough of them. A folder is packed into a single tar archive first. Links and anything else that isn't an ordinary file or folder are left out, and scramble says so. With no file or folder named, scramble asks for a secret at the terminal, twice, without showing it. Neither command needs a vault, and both are on the first screen of the interactive menu.

- **By default** it makes two shards and both are required. Each shard on its own is uniformly random.
- **`--shards n --required k`** makes `n` shards, any `k` of which rebuild the file (k-of-n threshold sharing, section 4.3). For example, `--shards 3 --required 2` gives a spare so that losing one place is not fatal, and `--shards 5 --required 3` gives five people one shard each.

**Shard format 3.** This section specifies shard format 3, which openxor writes and reads. It replaces format 2, which the end of this section describes briefly, with the reason it was replaced. Section 4.4 gives the security argument for format 3, which nobody outside the project has reviewed yet.

**Notation.** `a ‖ b` is `a` followed by `b`, and `B[i : j]` is bytes `i` to `j − 1` of `B`. Numbers stored in several bytes are little-endian. `MAC(X, key)` is the one-time MAC of section 4.2 of the byte string `X`, under a 32-byte key whose first 16 bytes give `r` and last 16 give `s`, each read with its top bit cleared and with `p` read as 0. Clearing the top bit of a 16-byte value sets bit 7 of its last byte to 0, so that, read as a little-endian number, it is below 2^127.

**The shared block.** What is shared is not the bare file but a block that also holds its kind and name, so neither shows in a shard, and a naming key and a check pad for each of the `n` shards:

| Offset | Size | Contents |
|---|---|---|
| 0 | 1 | kind: `0x01` a file, `0x02` a folder (its tar archive), `0x03` typed text |
| 1 | 1 | name length `m`; 0 for typed text |
| 2 | `m` | the original file or folder name, UTF-8 |
| `2 + m` | 8 | content length `c` |
| `10 + m` | `c` | the file, the folder's tar archive or the typed text |
| `10 + m + c` | `L − 48n − 10 − m − c` | zero bytes |
| `L − 48n` | `32n` | naming keys `K_1 … K_n`, 32 bytes each, as they were read |
| `L − 16n` | `16n` | check pads `s_1 … s_n`, 16 bytes each, each with its top bit cleared |

The block's length `L` is the length of its fields, `10 + m + c + 48n` bytes, rounded up with Padmé (Nikitin et al. 2019), then to a multiple of 16, and is at least 4096 bytes. Padmé rounds a length `x` of 2 or more like this: with `E = ⌊log2 x⌋` and `S = ⌊log2 E⌋ + 1`, if `E` is more than `S` it rounds `x` up to a multiple of `2^(E − S)`, and otherwise it leaves `x` as it is. So a shard's size shows only roughly how big the file is, and every secret of at most `4,086 − 48n` bytes (3,990 with two shards) gives shards of the same size.

**Keys and pads.** Shard number `j`, from 1 to `n`, has a naming key `K_j = B[L − 48n + 32(j − 1) : L − 48n + 32j]` and a check pad `s_j = B[L − 16n + 16(j − 1) : L − 16n + 16j]`, found from the number in its header. `M = B[0 : L − 16n]` is the block without the pads; it includes the naming keys. No shard file holds any `K_j` or `s_j` itself, only its share of them.

**Sharing.** Each byte of the block is shared on its own (section 4.3). Byte `b` of shard number `x`, from 1 to `n`, is

```
block[b] + c1[b]·x + c2[b]·x^2 + … + c(k−1)[b]·x^(k−1)
```

in GF(2^8), where addition is XOR and `cj[b]` is a random coefficient. These coefficients are `(k − 1) · L` random bytes in all. openxor reads them 65,536 bytes of the block at a time: for a chunk of `w` bytes, first the `w` coefficients of `x`, one for each byte of the chunk in order, then the `w` coefficients of `x^2`, and so on. The order matters only for reproducing the test vectors (appendix A.4). This is format 2's sharing, unchanged.

**The arithmetic.** GF(2^8) is the bytes, with XOR as addition, and multiplication of bytes as polynomials whose coefficient of `x^i` is bit `i`, modulo `x^8 + x^4 + x^3 + x + 1`, the polynomial AES uses. For example, `d1·02 = b9`. To rebuild from `k` shards with different numbers `x_1 … x_k` and bytes `y_1 … y_k`, each byte of the block is the value at 0 of the polynomial through those points: the sum over `i` of `y_i[b] · w_i`, where `w_i` is the product, over every `m` other than `i`, of `x_m / (x_m + x_i)`. Division is multiplication by the inverse, and in GF(2^8) subtraction is XOR, the same as addition.

**The order randomness is read in.** Scramble reads `Need(secret, k, n) = (k − 1) · L + 64n` random bytes, in this order:

1. the naming keys `K_1 … K_n`, `32n` bytes, stored in the block as they are read;
2. the check pads `s_1 … s_n`, `16n` bytes, with the top bit of each cleared before it is stored;
3. the sharing coefficients, `(k − 1) · L` bytes, in the order given under Sharing;
4. last, the own keys `r_1 … r_n`, `16n` bytes, with the top bit of each cleared.

Reading the own keys last puts them after everything that someone holding `k` shards could work out (section 4.4). `Need` refuses, as scramble does, unless `2 ≤ k ≤ n ≤ 255` and the kind and name are valid (step 1 below). The set ID doesn't come from these bytes but from the operating system's generator (see Randomness below).

**Shard files.** Each shard file holds a readable header, the shard's `L` bytes, three 16-byte values that check it, and a SHA-256 checksum, `113 + L` bytes in all:

| Offset | Size | Field | Contents |
|---|---|---|---|
| 0 | 4 | magic | `OXS1` |
| 4 | 1 | version | `0x03` |
| 5 | 1 | flags | bit 0: made from hardware randomness; the other bits are 0 |
| 6 | 1 | `k` | how many shards rebuild the file |
| 7 | 1 | `n` | how many shards were made |
| 8 | 1 | number | this shard's number `j`, 1 to `n` |
| 9 | 16 | set ID | random, the same in every shard of one scramble |
| 25 | 8 | length | `L` |
| 33 | `L` | shard bytes | `data_j`, the block shared at `x = j` |
| `33 + L` | 16 | own key | `r_j`: random, top bit cleared, in this file and nowhere else |
| `49 + L` | 16 | own check | `τ_j = MAC(H_j ‖ M, r_j ‖ s_j)` |
| `65 + L` | 16 | naming check | `σ_j = MAC(H_j ‖ data_j ‖ r_j ‖ τ_j, K_j)` |
| `81 + L` | 32 | checksum | SHA-256 of everything before it |

`H_j` is the header: the file's first 33 bytes, exactly as written. So the own check covers the header followed by `M`, `33 + L − 16n` bytes, under the key `r_j ‖ s_j`. The naming check covers the file's first `65 + L` bytes, which are the header, the shard bytes, `r_j` and `τ_j`, under the key `K_j`. Each key makes one tag only. The checksum catches accidental damage. It doesn't stop deliberate changes, because anyone can compute it again. The original name and kind are not in the header. Shard files are named like `taxes.pdf.shard-1-of-3.oxs`, with a very long name shortened to fit, and can be renamed freely.

**Scramble, step by step.**

1. Check that `2 ≤ k ≤ n ≤ 255`, and check the kind and name: typed text has no name, and a file or folder name is 1 to 255 bytes of UTF-8, not `.` or `..`, with no `/`, `\` or control character (U+0000 to U+001F or U+007F to U+009F). Work out `L`.
2. Read the 16-byte set ID from the operating system's generator.
3. Read the naming keys and the check pads, clear the top bit of each pad, and lay out the block `B`.
4. Share `B`, reading the coefficients, to give each shard its `L` bytes.
5. Read the own keys, and clear the top bit of each.
6. For each `j` from 1 to `n`, write the header `H_j`, then compute `τ_j`, then `σ_j`, then the checksum.
7. Check the work. First, as in format 2: when there are at most 1,000 combinations of `k` shards, rebuild `B` in memory from each one and compare it with the original; when there are more, rebuild from shards 1 to `k`, compare, and check that each of the other shards lies on the same polynomials, so that every combination rebuilds `B`. Then unscramble all `n` files in memory, in the order 1 to `n`, as below: it must accept the first rebuild, name no shard and give back the secret exactly. If anything differs, make no shards: it means a bug or faulty memory.
8. Save each file, never overwriting one, then read each back and compare it with what was written.
9. Clear the block, the naming keys, the check pads, the own keys, the coefficients and every `τ` and `σ` from memory.

If reading the randomness fails at any point, scramble makes no shards. `scramble` never deletes the original.

**Reading a shard file.** `unscramble` refuses a file in the first of these cases that applies:

1. It has fewer than 4 bytes, or its first 4 aren't `OXS1`: it isn't a shard.
2. It has fewer than 33 bytes: it is damaged.
3. Its version byte, at offset 4, isn't 3: it is in another version. Versions 1 and 2 came from test versions of openxor, before its first release.
4. Any of these makes it damaged: its length isn't exactly `113 + L`, compared without overflow, since the length field can hold up to 2^64 − 1; its checksum doesn't match; a flag other than bit 0 is set; `k`, `n` and the number don't satisfy `2 ≤ k ≤ n ≤ 255` and `1 ≤ number ≤ n`; `L` is less than 4096, isn't a multiple of 16, or is less than `10 + 48n`; or the top bit of `r` is set.

So, for a file that passes, writing its header again from its fields gives back exactly the 33 bytes given.

**Unscramble, step by step.** Positions count from 0, in the order the files are given, damaged ones included, and every position below means this.

1. Read every file as above. If any isn't a shard, or is in another version, refuse with that, for the first such file, whatever damaged files come before it.
2. If any file is damaged, refuse, naming every damaged file. With `--skip-damaged`, leave the damaged files out instead, and say that the check then rests on the other files only. From here on, "the files" means the ones not left out. If none is left, refuse: too few shards.
3. Check the files in order, one at a time, each against the first. If one's set ID differs from the first file's, refuse: shards of different scrambles, with the positions of the first file and of that one. Otherwise, if its flags, `k`, `n` or `L` differ from the first file's, refuse: a conflict, with the same two positions and the first of flags, `k`, `n` and length that differs.
4. A file whose first `33 + L` bytes, its header and shard bytes, are the same as those of an earlier one of the files, not one left out, is a repeat of it. The other files are the candidates. Repeats are not rebuilt from, but they are checked in steps 6 and 7 like every other file.
5. If the candidates hold fewer than `k` different numbers, refuse: too few shards, with `k`, `n` and how many different numbers they hold.
6. Try combinations of `k` candidates with `k` different numbers, in the order below, at most 1,000. For each, rebuild `B′` from their numbers and shard bytes as The arithmetic above says, and let `M′ = B′[0 : L − 16n]`. Each file `g`, repeats included, confirms `B′` if `MAC(H_g ‖ M′, r_g ‖ s′_j)` equals its `τ_g`, where `j` is `g`'s number, `s′_j` is the check pad for `j` in `B′`, and `H_g`, `r_g` and `τ_g` are `g`'s own. The MAC reads `s′_j` with its top bit cleared, as it reads every key, so a rebuild isn't refused because that bit is set. Check every file for every rebuild. Accept the first rebuild that every file confirms.
7. If a rebuild is accepted, read the kind, name and content from `M′`. Refuse with a format error if the kind isn't 1, 2 or 3, typed text has a name, a file or folder name isn't valid (step 1 of scramble), `10 + m + c` is more than `L − 48n`, or any byte from `10 + m + c` up to `L − 48n` isn't 0. Otherwise, name every file `g`, repeats included, whose `σ_g` isn't the MAC of the first `65 + L` bytes of `g` under `K′_j`, the naming key for `g`'s number in `B′`. Return the secret, the positions of the `k` files rebuilt from, the positions named, how many rebuilds were tried, and how many combinations there are.
8. If no rebuild is accepted, refuse. If no file confirmed any rebuild that was tried, it is a mismatch. Otherwise it is a disagreement, which lists, for each of the first 4 rebuilds tried that at least one file confirmed, the positions it was rebuilt from, the positions that confirmed it and the positions that didn't. Both report how many rebuilds were tried and how many combinations there are.
9. Clear every rebuilt block, every key and pad, and every `r`, `τ` and `σ` from memory. Never show or log any of them, or any digest of a rebuilt block.

Nothing else names a file: format 3 doesn't name shards as "not fitting". Every comparison of tags, checksums and shard bytes takes the same time whatever the bytes. `unscramble` never overwrites anything, and restores a folder only after checking that no entry is a link or device or would reach outside the folder.

**The order of combinations.** Write each combination as the positions of its `k` files, in increasing order. Combination A comes before combination B when, at the last place where they differ, A has the smaller position. So the first combination is made of the first `k` candidates. Then come all those whose last file is the next candidate, then all those whose last file is the one after that, and so on; among combinations with the same last file, the same rule orders the rest. For example, with four candidates at positions 0 to 3 and `k = 2`, the order is 0 and 1; 0 and 2; 1 and 2; 0 and 3; 1 and 3; 2 and 3. A combination with two files of the same number is skipped and not counted. The order depends only on positions and numbers, never on what the files hold. Every combination of earlier files is tried before any that uses a later one, so putting the shards you trust most first helps. The number of combinations is counted the same way, and given as 1,001 when there are more than 1,000.

**Refusals.** Each refusal reports this:

| Refusal | Step | Reports | `error` in the test vectors |
|---|---|---|---|
| not a shard | 1 | the position of the first such file | `not_shard` |
| another version | 1 | the position of the first such file, and its version | `version` |
| damaged | 2 | the positions of every damaged file | `damaged` |
| different scrambles | 3 | the positions of the first file and of the first that differs | `mixed` |
| conflict | 3 | the same two positions, and which field: flags, `k`, `n` or length | `conflict` |
| too few shards | 2 or 5 | `k`, `n` and how many different numbers the candidates hold, all 0 when no file is left | `too_few` |
| mismatch | 8 | how many rebuilds were tried, and how many combinations there are | `mismatch` |
| disagreement | 8 | the same, and up to 4 rebuilds, each with the files it was rebuilt from, who confirmed it and who didn't | `disagree` |
| format | 7 | nothing more | `format` |

**What unscramble says.** Format 3's command says these things, in these words or plainer ones. It never claims more, and never shows a digest of a rebuilt block:

- **When it rebuilds,** for example: "✓ Rebuilt taxes.pdf from 3 shards and saved it as taxes.pdf. All 5 shards you gave confirm it, each with its own one-time check. If at least one of them reached you without anyone else reading it, such as one you kept yourself, this is what was scrambled. The chance that it isn't is far too small to matter (white paper section 4.4)." For shards labelled standard randomness, the last two sentences are instead: "If at least one of them reached you without anyone else reading it, such as one you kept yourself, this is what was scrambled, unless someone can work out the standard randomness the shards were made from, as a fast P = NP method might (white paper section 4.4)." Then come the lines for any shard it names (below), and then the label, as format 2 shows it.
- **For a damaged shard it left out with `--skip-damaged`:** "Left out taxes.pdf.shard-2-of-5.oxs: it is damaged. The check now rests on the other shards only, so trust the result only if one of them reached you without anyone else reading it."
- **For each shard it names,** after saying what confirms the rebuild: "taxes.pdf.shard-4-of-5.oxs confirmed the rebuilt file, like every shard you gave, but it fails a second check, whose key is inside the rebuilt file. So if at least one of the shards you gave reached you without anyone else reading it, this shard isn't exactly as scramble made it, but the change didn't affect the rebuilt file." For a typed secret or a folder, it says "the rebuilt secret" or "the rebuilt folder" instead of "the rebuilt file". With `--skip-damaged`, it says "every undamaged shard you gave" and "the undamaged shards you gave". For shards labelled standard randomness, it adds at the end: "unless someone can work out the standard randomness the shards were made from". The condition is needed because naming is proven only for a rebuild that is right (Theorem 2), which Theorem 1 gives only with an anchor.
- **For a damaged shard, without `--skip-damaged`:** "taxes.pdf.shard-2-of-5.oxs is damaged: its checksum doesn't match its contents, or it holds values no shard can have. openxor won't rebuild while a damaged shard is given, because it might be the shard the check rests on. To rebuild from the other shards anyway, add --skip-damaged." It names every damaged shard.
- **For a disagreement:** "No rebuild is confirmed by every shard you gave." Then, for each rebuild listed, the shards it was rebuilt from, the shards that confirmed it and those that didn't, by file name; if it lists 4, it adds "openxor lists at most 4 of these." Then: "At least one shard was made up or changed, and openxor can't tell which. Shards that agree with each other aren't necessarily honest. Don't leave shards out just to make this message go away. If you try again without some, keep in any shard that nobody else could have read: the check rests on it." If it stopped at 1,000 rebuilds, it adds: "openxor tried 1,000 of the more than 1,000 ways to combine them."
- **For a mismatch:** "No shard you gave confirms any file openxor rebuilt from them, so at least one shard was made up or changed, or they don't belong together. If you have other shards from the same scramble, try those." If it stopped at 1,000 rebuilds, it adds: "openxor tried 1,000 of the more than 1,000 ways to combine them."
- **For a version 1 or version 2 shard:** "taxes.pdf.shard-1-of-3.oxs was made by a test version of openxor from before its first release, in a shard format this version can't read. Unscramble it with the openxor that made it, then scramble it again."
- **For too few shards:** "This needs 3 shards; you gave 2. It was scrambled into 5 shards, and any 3 of them rebuild it." If some shards given were left out as damaged, or share a number, it says "you gave 2 that can be used". If a number was given more than once, it adds: "A shard number given more than once counts once." If `--skip-damaged` leaves out every shard given: "Every shard you gave is damaged, so there is nothing to rebuild from."
- **For shards of different scrambles:** "taxes.pdf.shard-1-of-3.oxs and notes.txt.shard-2-of-2.oxs come from different scrambles, so they can't be combined; give shards from one scramble only."
- **For a conflict:** "taxes.pdf.shard-1-of-3.oxs and taxes.pdf.shard-2-of-3.oxs say they come from the same scramble but disagree about how many shards it takes to rebuild it, so at least one of them was changed after it was made. If you try again without one of them, keep in any shard that nobody else could have read: the check rests on it." For the other fields, it says "whether hardware randomness made them", "how many shards were made" or "how long the shards are".
- **For a format error:** "Every shard you gave confirms what openxor rebuilt, but it isn't in openxor's format, so openxor won't restore it."
- **For a file that isn't a shard:** "notes.txt isn't an openxor shard."
- **For a shard of a newer version:** "taxes.pdf.shard-1-of-3.oxs was made by a newer version of openxor; use the latest openxor to unscramble it."

**In the menu.** The menu's unscramble follows the same steps. It asks for shards one or several at a time. Once the shards given hold enough different numbers to rebuild, it says so, and asks for a shard you kept yourself if you haven't given it yet, because the check rests on it. It rebuilds when you press Enter on an empty line, or once you have given a shard of every number. It may ignore a file given only if every byte of it is the same as a file already given, because two files with the same header and shard bytes can differ in their own key and checks, and ignoring the wrong one could leave the anchor out. It never quietly leaves out a damaged file, a file from a different scramble, a file that isn't a shard or one in another version: it refuses, as the command does, or, for a damaged file, asks whether to go on without it, which then works like `--skip-damaged`.

**What scramble says.** After saving the shards, scramble, on the command line and in the menu, also says: "Keep at least one shard where nobody else can read it, such as with you. Give it to unscramble with the others: the check that the file wasn't changed rests on it."

**Randomness.** All of scramble's random bytes, the naming keys, the check pads, the coefficients and the own keys, are made the same way as pads (section 5): from every hardware source that passes its start-up check, extracted, and mixed with the operating system's generator, all through the health tests. The set ID is in every header for anyone to see, so it comes from the operating system's generator alone. With no hardware source, `scramble` makes nothing unless the user adds `--standard-randomness`, and the menu asks (section 5.6). Shards made from the standard randomness alone are not P = NP-proof: the generator stretches a short seed, and every block has bytes that can be guessed, such as its kind and its length, so a fast P = NP method with `k − 1` shards could solve for the seed and rebuild the file. Such a method could also work out every own key, so the checks of such shards have no proven strength either.

Making `(k − 1) · L + 64n` random bytes takes as long as making that much pad. A typed secret or a small file needs 4 KB for each required shard but one, plus 64 bytes for each shard, which takes a moment after the start-up check, so openxor doesn't time the sources for up to 16 KB. For more, it times them together for about a second, as `generate` does, says how long the shards will take if that is more than a few seconds, and shows its progress. The computers openxor is tested on make roughly 10 to 130 KB of hardware randomness a second, less while they are busy, so with `k = 2` a 1 MB file takes about 10 seconds to 2 minutes, and a 100 MB file about 15 minutes to 3 hours; each further required shard adds the same again. When it would take more than 10 minutes, the menu offers to wait, to use the standard randomness instead, labelled as below, or to make nothing; the command line says how long and goes on. If a health test fails, a source stops sending, or the user presses Ctrl-C, `scramble` stops, removes any shard it had already saved, and says that no shard files were saved and the original is untouched.

**How long the rest takes.** Apart from making the randomness, scramble and unscramble took less than 2 seconds for a 16 MB file on each machine measured. These times were measured once each on one of openxor's test machines, a GitHub Actions Linux runner with an Intel Xeon 6975P-C processor and 4 threads, on a file of 16,000,000 bytes held in memory. They used the operating system's generator, so they leave out making hardware randomness, and they leave out reading and writing files. Scramble's times include its own check (step 7). A MB here is 1,000,000 bytes.

| Command | Shards | Time | Speed |
|---|---|---|---|
| `scramble` | 2, both required | 0.355 s | 45.1 MB/s |
| `scramble` | 5, any 3 required | 1.262 s | 12.7 MB/s |
| `unscramble` | both of the 2 given | 0.122 s | 131.2 MB/s |
| `unscramble` | 3 of the 5 given | 0.179 s | 89.6 MB/s |
| `unscramble` | all 5 given | 0.267 s | 59.8 MB/s |

Two other runs of the same code, in the same order, took 0.380, 1.531, 0.123, 0.184 and 0.275 seconds on a runner with an AMD EPYC 9V74 processor, and 0.481, 1.824, 0.146, 0.217 and 0.320 seconds on one with an AMD EPYC 7763. A run of `unscramble` that reaches the limit of 1,000 rebuilds wasn't timed. Every file given checks every rebuild, so such a run does up to about 1,000 times the work of one rebuild.

**The label.** The flags byte of every shard says whether hardware randomness made it: openxor sets it only if every random byte included a hardware source. `unscramble` shows it as "made from hardware randomness: P = NP-proof" or "standard randomness: not P = NP-proof", and refuses shards of one set whose labels disagree. In format 3 the label is in the header, which each shard's own check covers, so with an anchor (section 4.4) a changed label makes `unscramble` refuse. The label still says only what scramble was told about its randomness, because scramble can't tell hardware randomness from any other. In format 2, whoever holds a shard can change its label and compute the checksum again.

Making a new version of a file always uses fresh randomness. Reusing a sharing polynomial for two versions would reveal how they differ.

**Format 2, and why it was replaced.** Format 2 is what openxor wrote before format 3. Its header is the same, with version `0x02`. Its block ends with a 32-byte SHA-256 fingerprint of the rest instead of naming keys and check pads, so its fields take `42 + m + c` bytes. Its files have nothing between the shard bytes and the checksum, so they are `65 + L` bytes long. Its `unscramble` accepts the first combination whose rebuild matches the fingerprint, and names any other shard given that doesn't lie on the same polynomials as not fitting. The fingerprint shows only that shards fit together. It has no secret in it, so whoever controls what a rebuild gives can compute a matching one. As reported in issue 16, when `k` is at least 3 and there are at least two spare shards (`n` is at least `k + 2`), holders of `k − 1` shards who know nothing about the file can make format 2 rebuild a file of their choosing, and name honest shards as the ones that don't fit. And a single holder who knows or guesses the content can change it, with any `k` and `n`, including the default of two shards with both required. Format 3 replaces the fingerprint with checks that rest on keys the people holding other shards never see (section 4.4). It refuses format 2 shards, as format 2 refuses format 1, which had no flags byte. [Draft 0.4.1](https://github.com/orlyjamie/openxor/blob/a9140b3af1ce785fd12cc13ba9a7a998d943e1f6/docs/whitepaper.md) of this paper describes format 2 byte for byte.

**Possible future work.** A `--trust FILE` option could accept a rebuild that the shards you name as trusted confirm, even if other shards don't, and refuse if two trusted shards disagree. Format 3 doesn't offer it for now: it refuses whenever any shard given fails its check (open question 1).

**No single-file password mode.** openxor does not offer a password-only way to protect a file in one output. A password holds a few dozen bytes of secret; a file holds far more. Information-theoretic secrecy requires a key at least as long as the data (Shannon 1949), so any single-file password scheme is computational and falls to a fast P = NP method. Existing tools do that kind of encryption well; openxor leaves it to them.

## 11. What survives P = NP, layer by layer

| Layer | Protects | Mechanism | Holds against a fast P = NP method? |
|---|---|---|---|
| Message contents in transit | confidentiality | one-time pad | **yes** |
| Message integrity in transit | tampering, forgery | one-time MAC | **yes** |
| Replays | reading a message twice | erased ranges | **yes** |
| Message length | content size | rounding | partly: rounded length is visible |
| Vault at rest | a stolen or copied drive | Argon2id and AES-256-GCM | **no** |
| Pickup code in transit | an intercepted drive | Argon2id and AES-256-GCM | **no** |
| Pad randomness | predictable pads | hardware noise (timing jitter, processor noise instruction, USB generator), Toeplitz extraction, XOR with OS generator | yes, if at least one hardware source has the min-entropy openxor credits it with |
| Downloads | tampered binaries | signatures | **no**; rebuilding from source does not depend on them |
| Shard secrecy | reading a file from fewer than `k` shards | threshold secret sharing, with coefficients made like pads | yes, if at least one hardware source has the min-entropy openxor credits it with; **no** for shards labelled "standard randomness" (section 10) |
| Shard integrity, format 3 | altered or made-up shards | each shard's own one-time MAC check, and every shard given must confirm (section 4.4) | yes, if at least one shard you give reached you without anyone else reading it, and at least one hardware source has the min-entropy openxor credits it with, in the stronger form of section 4.4; **no** without such a shard, or for shards labelled "standard randomness"; not yet reviewed outside the project |
| Shard integrity, format 2 (replaced, and now refused) | altered or made-up shards | SHA-256 fingerprint inside the shared block | **no**, and not against ordinary computers either (section 10) |

In short: what crosses the network stays unreadable forever; what sits on a drive is protected by physical custody first and ordinary encryption second.

## 12. Comparison with existing tools

| | Key agreement | Survives quantum computers | Survives fast P = NP | Needs physical exchange |
|---|---|---|---|---|
| TLS 1.3 | ECDHE (plus ML-KEM in hybrid modes) | with ML-KEM, yes | no | no |
| Signal | PQXDH and Double Ratchet | yes, against current knowledge | no | no |
| OpenPGP | RSA or ECC | no | no | no |
| WireGuard with a pre-shared key | Noise plus symmetric PSK | yes, with a strong PSK | no | yes, for the PSK |
| Quantum key distribution | quantum channel | yes | yes, if authenticated with a pre-shared key | dedicated hardware and fibre |
| openxor | none; pad delivered physically | yes | **yes, for messages in transit** | yes |

## 13. Build and release integrity

- Releases are built by GitHub Actions from a tagged commit on `main` whose tests passed. Each is built separately on Linux, macOS and Windows machines with the exact Go toolchain named in `go.mod`, `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` and `-ldflags "-s -w -buildid="`. A release is made only if every machine produced byte-for-byte identical files, and anyone can rebuild it with `scripts/release.sh` and compare fingerprints.
- Each release carries `SHA256SUMS`, `release.json` and a signed build-provenance attestation per file, verifiable with `gh attestation verify`. The workflow only makes a draft; a person publishes it.
- The Go module path is `openxor.com`. Go's checksum database records every published version.
- `release.json` is dated with the tagged commit's own date (`git show -s --format=%cs`), not the day of the build, so running the workflow again on the same tag writes the same file.
- The website shows the file fingerprints from the release's `release.json`, which `scripts/build_site.py --release` builds into the page, and can check them against the fingerprints GitHub itself records for each uploaded file. Where its copy of the repository has the release's commit, `build_site.py` also checks that the date is that commit's date.

Signatures and the checksum database are computational. Rebuilding from source and comparing fingerprints is not.

The check that a tag is on `main` and tested runs inside the workflow, so it catches mistakes; who may create release tags is a repository setting.

## 14. Limits

- The pad must travel physically. That is the point, and the cost.
- One byte of pad per byte sent.
- Metadata is visible: that messages exist, when, their rounded length, and the pad offset.
- Stored pads are only as safe as the drive's physical custody and the password.
- A compromised computer defeats any cipher.
- Erasure on flash storage is not guaranteed.
- Shards keep a file secret. Shard format 3, which openxor writes, stops people who hold shards from changing what is rebuilt only if you give `unscramble` at least one shard that nobody else has read; section 4.4 explains why no shard format can without one. Its argument hasn't been reviewed outside the project.
- With format 3, one made-up or changed shard can be enough to make `unscramble` refuse: it refuses rather than guess which shard is bad. If every shard given still confirms the rebuilt file, it rebuilds it, and names any shard that fails its second check.
- openxor is experimental and unaudited.

## Open questions

1. **Robust shards.** How should `unscramble` detect a deliberately altered shard without computational assumptions, and still rebuild the right file? The same goes for the label in each shard's header (section 10). *Draft 0.4.1:* issue 16 showed that shard format 2 doesn't stop people who hold shards from changing what is rebuilt, because its fingerprint has no secret in it (section 10). *Detection answered in Draft 0.5, under the anchor model:* shard format 3 (sections 4.4 and 10) gives each shard its own one-time MAC key, kept out of every other shard, and accepts a rebuilt file only if every shard given confirms it. With that, made-up and altered shards, and a changed label, can't get a wrong file accepted, except with a tiny chance that section 4.4 bounds, as long as at least one shard given reached you without anyone else reading it. Section 4.4 also explains why no shard format can do this without such a shard. openxor writes format 3, which hasn't yet been reviewed outside the project. *Still open:* robustness without an anchor, that is, rebuilding the right file when some shards are bad and none is known to be unread, for example with robust secret sharing and an honest majority of shards. Also open: whether to add a `--trust FILE` option (section 10).
2. **Hardware randomness on Apple silicon.** *Answered in Draft 0.3:* Apple silicon Macs don't offer programs a hardware random number instruction, so openxor uses timing jitter there, which needs no extra hardware. A USB generator can be added with `--rng`.
3. **Per-chunk keys.** Encrypting each pad chunk under its own key, and destroying that key once the chunk is used up, would make erasure depend on overwriting 32 bytes rather than 64 KiB. Is the extra bookkeeping worth it?
4. **Offset privacy.** The offset reveals roughly how much has been sent. Starting each pad at a random offset hides the absolute count; hiding the differences between messages needs more. Is that worth the complexity?
5. **Argon2id parameters.** *Decided in Draft 0.1.1:* fixed settings for every vault, a `selftest` warning on slow computers, and an optional `--harder` setting (section 6.4).
6. **Test vectors.** *Published in appendix A:* for the one-time MAC and the message format in Draft 0.2, and for shard format 2 in Draft 0.4, replaced in Draft 0.5 by the shard format 3 vectors of appendix A.4.
7. **Credited rate for timing jitter.** Is 1/2 bit per sample conservative enough on every processor family? A full SP 800-90B assessment for each family (a million samples, every estimator, restart tests) would tell, and might justify more.

## Appendix A. Test vectors

These known-answer tests let anyone check an implementation of the one-time MAC (section 4.2), the message format (section 7) and the shard format (section 10) against openxor's. Every byte of every MAC and message vector is in `internal/vectors/testdata/vectors.json` in the [repository](https://github.com/orlyjamie/openxor/blob/main/internal/vectors/testdata/vectors.json), and every byte of every shard vector is in `shard/testdata/vectors.json`, also in the [repository](https://github.com/orlyjamie/openxor/blob/main/shard/testdata/vectors.json). That file holds shard format 3's vectors (A.4). openxor's Go tests check them on every change, and so do `scripts/check_vectors.py` and `scripts/check_shard_vectors.py`, second implementations in Python written from this paper alone; `openxor selftest` checks the MAC and message vectors on the user's own computer. Byte strings are hexadecimal, and numbers stored in several bytes are little-endian, as everywhere in openxor.

### A.1 The test pad

Real pads are random, so they can't be written down. For the vectors, the pad is SHA-256 in counter mode, which anyone can recompute:

```
block(i)  = SHA-256("openxor test pad" || i as 8 bytes, little-endian)
test pad  = block(0) || block(1) || block(2) || …
```

`"openxor test pad"` is the 16 ASCII bytes of that text, with nothing after them. Byte `o` of the test pad is byte `o mod 32` of `block(⌊o / 32⌋)`. Its first 64 bytes are:

```
d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9
003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9
```

The test pad is not random. It is only for testing, and must never be used for real messages.

### A.2 One-time MAC

The first 16 bytes of each key give `r` and the last 16 give `s` (section 4.2). Keys 1 to 5 are test pad bytes; keys 6 and 7 are edge cases for the field arithmetic. An empty message has no blocks, so its tag is `s`.

```
1  empty message
   key      d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9   (test pad bytes 0 to 31)
   message  (empty)
   tag      fa513609e61ee5fc5306d7d4309db359

2  one zero byte
   key      003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9   (test pad bytes 32 to 63)
   message  00
   tag      0a06df80d696dc4569f086530158ed02

3  15 bytes: one full block
   key      021cea8fad0a7e4801f305d928799d3160dc3a66871791744a504df345a1126e   (test pad bytes 64 to 95)
   message  000102030405060708090a0b0c0d0e
   tag      0a30c15fbecbc54b285a2e9ed9ba7374

4  16 bytes: a full block and a block of one byte
   key      d1fa7ebe321d141650be6f2078b0b6ac938b35ae2026756fe16e2b16d103f128   (test pad bytes 96 to 127)
   message  000102030405060708090a0b0c0d0e0f
   tag      03ea260c87ff796fdbe4c13ff0f7b413

5  35 bytes of text: three blocks
   key      c5e05463568f43ee19a6feb815e82f5f730f614be7ce6e29ddfde6c92e9ef774   (test pad bytes 128 to 159)
   message  4861737461206c612076697374612c20626162792e2049276c6c206265206261636b2e
            ("Hasta la vista, baby. I'll be back.")
   tag      9a8ad33388ef35564d38fcc2ae383214

6  key of all ff bytes: after the top bits are cleared, r and s are both p, so both become 0 and every tag is 0
   key      ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
   message  ffffffffffffffffffffffffffffffff
   tag      00000000000000000000000000000000

7  r = s = p − 1, with three full blocks of ff bytes
   key      fefffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffff
   message  ff repeated 45 times
   tag      ffffffffffffffffffffffffffffff7d
```

### A.3 Messages

Each message uses the test pad's bytes from its offset: first the 32-byte MAC key, then `B` encryption bytes (section 7.1). In the padded plaintext the type byte is `01` for text and `02` for a file, and the content length is 4 bytes, little-endian. The tag covers the version, flags, offset and ciphertext.

**Text at offset 0.** The content is `Hasta la vista, baby`, 20 bytes.

```
content           4861737461206c612076697374612c2062616279
padded plaintext  01 14000000 4861737461206c612076697374612c2062616279 00000000000000
                  (type 01 for text, length 20, the content, zero bytes up to B = 32)
pad               test pad bytes 0 to 63
  MAC key         d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9
  encryption      003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9
message           56 bytes:
  version, flags  01 00
  offset          000000000000
  ciphertext      012e105c97293ae0121d5c7ac203df7cad71c45c5a9d1b88ac890ad7eab4c9d9
  tag             16737c23e6a4afddcf2bd1eae9038e2d
one line          oxr:AQAAAAAAAAABLhBclyk64BIdXHrCA998rXHEXFqdG4isiQrX6rTJ2RZzfCPmpK_dzyvR6ukDji0
```

As a block:

```
-----BEGIN OPENXOR MESSAGE-----
AQAAAAAAAAABLhBclyk64BIdXHrCA998rXHEXFqdG4isiQrX6rTJ2RZzfCPmpK/d
zyvR6ukDji0=
-----END OPENXOR MESSAGE-----
```

**The same text at offset `0x0123456789b0`** (1,250,999,896,496). This offset starts halfway through a test pad block, and uses all six bytes of the offset field.

```
content           4861737461206c612076697374612c2062616279
padded plaintext  01 14000000 4861737461206c612076697374612c2062616279 00000000000000
                  (the same as above)
pad               test pad bytes 0x0123456789b0 to 0x0123456789ef
  MAC key         c8f7aa7c3c19d2f6a0ba8ea360736fa70a323ed120939dafdba6d7bcd9a34672
  encryption      65b3a450db5af387750d30c2da3ef2ef5626b1b165bed362af352b78e841686d
message           56 bytes:
  version, flags  01 00
  offset          b08967452301
  ciphertext      64a7a450db1292f4016c10aebb1e84862552d09d45dcb200d6352b78e841686d
  tag             a073e0abdd149a29b8e5f7c597bb2774
one line          oxr:AQCwiWdFIwFkp6RQ2xKS9AFsEK67HoSGJVLQnUXcsgDWNSt46EFobaBz4KvdFJopuOX3xZe7J3Q
```

**A file at offset 64.** The file is called `notes.txt`, and holds `I'll be back.` and a line feed, 14 bytes.

```
content           49276c6c206265206261636b2e0a
padded plaintext  02 0e000000 09 6e6f7465732e747874 49276c6c206265206261636b2e0a 000000
                  (type 02 for a file, length 14, name length 9, "notes.txt", the content,
                  zero bytes up to B = 32; the flags byte is 01)
pad               test pad bytes 64 to 127
  MAC key         021cea8fad0a7e4801f305d928799d3160dc3a66871791744a504df345a1126e
  encryption      d1fa7ebe321d141650be6f2078b0b6ac938b35ae2026756fe16e2b16d103f128
message           56 bytes:
  version, flags  01 01
  offset          400000000000
  ciphertext      d3f47ebe32147a7924db1c0e0cc8c2e5b4e7598e4243550d800d4038db03f128
  tag             6b5a77ba2ce9b829a7f6b91acf71587d
one line          oxr:AQFAAAAAAADT9H6-MhR6eSTbHA4MyMLltOdZjkJDVQ2ADUA42wPxKGtad7os6bgpp_a5Gs9xWH0
```

**1,100 bytes of text at offset 128.** The content is `Hasta la vista, baby. ` (with a space at the end) repeated 50 times. Before padding, the plaintext is 1,105 bytes. That is more than 256, so Padmé rounds it (section 7.2): `E = ⌊log2 1105⌋ = 10` and `S = ⌊log2 E⌋ + 1 = 4`, so the last `E − S = 6` bits are rounded up, giving 1,152, already a multiple of 16. So `B = 1152`, and the message uses 1,184 pad bytes. Rounding to a multiple of 16 alone would have given 1,120. The message is 1,176 bytes long, too long to list here; all its bytes are in the JSON file, and these are the SHA-256 hashes:

```
content           SHA-256 1786b96fe1d5aebe9457fbc1f8b2412f68a124df655111d203819a5e6c1326b6
padded plaintext  SHA-256 1917316259c2003baacc21827e48a432deab149f092f5652c0d145507a1c8c59
message           SHA-256 21852739bc8fc60e5af2eea6a0e9ba5a78a445358b78a3798b48670780d0931c
  starts          01008000000000002fcbf0b2af5d857c
  tag             1ac061189cb8603814220f816d376819
```

### A.4 Shards

This section sets out exactly what `shard/testdata/vectors.json` holds for shard format 3 (section 10), so that openxor's Go code, which writes the file, and `scripts/check_shard_vectors.py`, which checks every byte of it again in Python from this paper alone, follow the same layout. The four format 2 vectors are listed in [Draft 0.4.1](https://github.com/orlyjamie/openxor/blob/a9140b3af1ce785fd12cc13ba9a7a998d943e1f6/docs/whitepaper.md#a4-shards).

**How the vectors are made.** The set ID of every vector is `000102030405060708090a0b0c0d0e0f`. The `Need(secret, k, n)` random bytes that scramble reads are test pad bytes 0 to `Need − 1` (A.1), in the order section 10 gives: the naming keys, the check pads, the coefficients, then the own keys. The test pad isn't random, so shards made from it must never be used for real secrets. The vectors are the typed secret `Hasta la vista, baby` and the file `notes.txt`, holding `I'll be back.` and a line feed, each into 2 shards with both required and into 5 shards with any 3 rebuilding it, as in format 2, with the file's 2-of-2 vector labelled standard randomness and the others hardware randomness; the file `counting.bin`, holding the 5,000 bytes 0, 1, 2, … 255, 0, 1, … in turn, into 5 shards with any 3 rebuilding it, labelled hardware randomness, whose block of 5,376 bytes is longer than 4,096; and the typed secret into 16 shards, any 2 of which rebuild it, labelled hardware randomness. Every vector has negative cases. The first vector's last one gives whole files, made as scramble would from the same randomness but from a block whose kind byte is 7, which every file confirms and which must be refused with a format error.

**One block, worked through.** In the typed secret's 2-of-2 vector, `n = 2` and `L = 4096`, so the naming keys start at byte 4,000 of the block and the check pads at byte 4,064. Its 4,224 random bytes are the naming keys, test pad bytes 0 to 63; the check pads, bytes 64 to 95; the 4,096 coefficients, bytes 96 to 4,191; and the own keys, bytes 4,192 to 4,223. Neither pad has its top bit set, so both are stored as read:

```
kind, name      03 00
content length  1400000000000000
content         4861737461206c612076697374612c2062616279
zero bytes      3,970
K_1             d53d03b9c516526b33f0da8419dcd113fa513609e61ee5fc5306d7d4309db3d9
K_2             003a105c97615b93667c7c16a323a915de05a5707aff7aead5890ad7eab4c9d9
s_1             021cea8fad0a7e4801f305d928799d31
s_2             60dc3a66871791744a504df345a1126e
```

Byte 0 of this block is `03`, and its coefficient is test pad byte 96, `d1`. So shard 1 holds `03 + d1·1 = d2`, and shard 2 holds `03 + d1·2 = 03 + b9 = ba`, where `+` is XOR.

**The shards.** Each shard file is `113 + L` bytes: 4,209 bytes, or 5,489 for `counting.bin`. Within a vector the headers differ only in the shard's number, shown here as `nn`: magic, version, flags, `k`, `n`, number, set ID and `L`. The file `notes.txt` 2-of-2 vector is labelled standard randomness (flags `00`); the others are labelled hardware randomness (flags `01`). `Need` is 4,224 bytes for 2 of 2, 8,512 for 3 of 5, 11,072 for `counting.bin` and 5,120 for 2 of 16. These are the first 16 shard bytes of each shard, after the header, and the SHA-256 of each whole file. `scripts/check_shard_vectors.py` checks that this list is exactly what it makes itself.

```
typed secret, 2 of 2  4f585331 03 01 02 02 nn 000102030405060708090a0b0c0d0e0f 0010000000000000
  shard 1  d2fa6abe321d141650be27410bc4d78c  44bf5e4073021b3ce6e1538c457ad2d032c37a7e364523fbc3697688d2537f3d
  shard 2  baefe867643a282ca0679621830f1663  23bf48dbcae175a91d23159c23adeee0111a4e7d38c019b8b1bdef8075d8e641

typed secret, 3 of 5  4f585331 03 01 03 05 nn 000102030405060708090a0b0c0d0e0f 0010000000000000
  shard 1  1178532091bef78874996bbd8744ea85  25654fe7c591854b5c49c92b4b7e603c550c979073760e33b92e9522de53e991
  shard 2  3b65395a616d223157f5956c314a7761  d7a6d7d9265e193a4f39892bf5948ae7d67edfe49afb3f5f6e741c1632399117
  shard 3  291d7e7af0d3d5b9236cb6b0c57afcc4  b75e4e44504a12bebd682f434731e4ab306f74d85998f922e4251cbd84207465
  shard 4  03a8f4dcb9f2358a64acb3f5056b21e2  3a3c8c669d7cd660ca5728bed532025cee9c9c6befdafa321b85ad457a588dbf
  shard 5  11d0b3fc284cc20210359029f15baa47  63140d5db45762b0aff2118b2f6703219a5b5e15f31e9576ef96fd813265c003

file notes.txt, 2 of 2  4f585331 03 00 02 02 nn 000102030405060708090a0b0c0d0e0f 0010000000000000
  shard 1  d0f310d14678673824c61b2e78b0b6ac  2299d7560337b0990ff01ebab08f0a7a3048200340370e849cd744aa2796ee69
  shard 2  b8e69208105f5b02d41faa4ef07b7743  507a58d464cc2a319b6f854437f45232003ae69349997de25a86513141b5a610

file notes.txt, 3 of 5  4f585331 03 01 03 05 nn 000102030405060708090a0b0c0d0e0f 0010000000000000
  shard 1  1371294fe5db84a600e157d2f4308ba5  2dc44e31d378b6bdbf4c760504ffa9b380e84fd3131b841b43b46183243633d6
  shard 2  396c43351508511f238da903423e1641  2c27fd74ab41f5c4bf3d945f5d0e2164547a1b3de66cb5acd7b7a04c7bc961a1
  shard 3  2b14041584b6a69757148adfb60e9de4  40570ac8dd27e7f443e2b28044a60a93264ef5756de2ddbaa9af600376001586
  shard 4  01a18eb3cd9746a410d48f9a761f40c2  78e4f0312fa0cd9b72cd5d4aa2b9630a01058c9ae961f34da9d7845dbd977434
  shard 5  13d9c9935c29b12c644dac46822fcb67  07f9a80da6ad8c8a0d13c84e893fa40fad3ab9566951f6e9a0bec24f19b02dc0

file counting.bin, 3 of 5  4f585331 03 01 03 05 nn 000102030405060708090a0b0c0d0e0f 0015000000000000
  shard 1  79bcb085a6bb948c90c7d57ad1373858  67545522a505be647c9eeb44191c6f46b06ef20a8741f8c9759fbdf39365b571
  shard 2  8a64283007b40af72776be5200ef72c7  e18da3c801368b74de863910da8654774922e08517c53db0c538e1a4d9724c9b
  shard 3  f2d4fbdad461ea12d9d6454ab8b6c28c  48d3d983e56054568bc00fa350217c7ba2368af6004ecc2556aed7c98a0fd253
  shard 4  fb9000a780762a697276fa02b3bb55b3  72b4a7dac7843a66a2f39a67b55b8c92b801a3edf46a5dd9e7de2d3d38899578
  shard 5  8320d34d53a3ca8c8cd6011a0be2e5f8  001ffa02754a1c57d779822cd57558b91f7030bcc2043873846c06b5541536d9

typed secret, 2 of 16  4f585331 03 01 02 10 nn 000102030405060708090a0b0c0d0e0f 0010000000000000
  shard  1  015e8419407f9d6f507dc9158e1ea067  c0f6520336185d8f0712ae3ccce9d87261db03f6547a4462f64c70cf49362641
  shard  2  07bc2f3280fe21dea0fa518992a0f8ae  11f925ed56ba75ffc1e68b0dcdf17949b05233231c09b5b56ac7aa007e329038
  shard  3  05e2bf2bc081bcb1f087d0fd6fca39e9  8c7feffb4877200f0462198bcf7474013784c6c3402c86b053d22c47fdac80de
  shard  4  0b6362641be742a75bef7aaaaac74827  e882f11edc8451492fcd96b77b7be4741b7f28f22c148f1a0389ac1f0e7489a2
  shard  5  093df27d5b98dfc80b92fbde57ad8960  b8f6965043fe51565c442635989118d9fe705434330c25fdeaf4417fec67327e
  shard  6  0fdf59569b196379fb1563424b13d1a9  e4c484b6c491e9372ba486f681eb0b1609d1bec1bb8a3ce8344a6fd216a9c812
  shard  7  0d81c94fdb66fe16ab68e236b67910ee  f3a485b426702122f14467f8f0839502db71e999749aa22c4599e24451e6f176
  shard  8  13c6f8c836d58455b6c52cecda09332e  5310728b45c0aa2ea8a859dd1b5e4b0bcd042fc7f51de1985b8370e40678193d
  shard  9  119868d176aa193ae6b8ad982763f269  b8ff5569157db1f55128aec1a24794d6b573b7da93f4080c07ab37bac5caa0af
  shard 10  177ac3fab62ba58b163f35043bddaaa0  fb0fdde9a8119c6dd6c419a5481dcc432d66b77c4ec3908cfbd717bf4e4cfebc
  shard 11  152453e3f65438e44642b470c6b76be7  6108ead331031b017c5ab53f0291bfa66fe4db43473a587efa033dbe15f260f7
  shard 12  1ba58eac2d32c6f2ed2a1e2703ba1a29  d07e1968d3f233f0032f8725511f3a52a741681cde9a170891004db61c4a6a81
  shard 13  19fb1eb56d4d5b9dbd579f53fed0db6e  3673054bcda681fb23ea2f08ec1516eb91f572a99e0b9ac53fff5885b3531ba5
  shard 14  1f19b59eadcce72c4dd007cfe26e83a7  fe7d105ac8b82fd40937f7b1b2814ddc50e8437e0756a7526cbaa2af28193ef7
  shard 15  1d472587edb37a431dad86bb1f0442e0  6439e9f13e8429fac6ce2bed688368d1089fb01a89e3d8b718b37b76000aa3b0
  shard 16  2397d78b6cb113aa779180603a8ec53c  912bca6778133134e4a304ee4c3c457dc729bba5b0da900d2df66c4769f30b5a
```

**The negative cases.** There are 39: 17 for the typed secret's 2-of-2 vector, 13 for its 3-of-5 vector, 2 for each of the next three and 3 for the 2-of-16 vector. 11 must be accepted, giving back the vector's own secret and naming exactly the changed shards that weren't left out as damaged: one shard in 5 of them, and none in the other 6. In one of those 6, the changed shard is left out with `--skip-damaged`; in the other 5, every shard given is as scramble made it. The other 28 must be refused: 6 as a mismatch, 4 as a disagreement, 5 as a conflict, 4 as damaged, 4 as too few shards, 2 as shards of different scrambles, and 1 each as not a shard, another version and a format error. Between them they give shards with their shard bytes, own key, own check or naming check changed; a shard renumbered as another; every label changed, or just one; other settings in one header; a shard of another vector with the same set ID; a shard given twice, or with a copy that has another own key; damaged and cut files, refused, or left out with `--skip-damaged`; a file that isn't a shard, a version 2 shard and an own key with its top bit set; no files at all; whole files from a block of an unknown kind, which every file confirms; and honest shards in other orders and subsets.

**The file.** It is one JSON object. Byte strings are lowercase hexadecimal, and numbers are JSON integers. Positions count from 0 in the order the files are given, damaged ones included, and every list of positions is in increasing order. A key that the tables below give only for some cases is absent in the others.

| Key | Type | Contents |
|---|---|---|
| `about` | text | what the file is, in words |
| `format` | integer | 3 |
| `about_randomness` | text | how each vector's random bytes are made, in words |
| `vectors` | list | the vectors |

**Each vector:**

| Key | Type | Contents |
|---|---|---|
| `name` | text | a short description |
| `kind` | text | `text`, `file` or `folder` |
| `file_name` | text | the original name; only for a file or a folder |
| `content` | bytes | the content |
| `required` | integer | `k` |
| `total` | integer | `n` |
| `hardware` | true or false | the label |
| `set` | bytes | the set ID, 16 bytes |
| `need` | integer | `Need(secret, k, n)`, which is `(k − 1) · L + 64n` |
| `randomness` | bytes | all `need` bytes that scramble reads, in the order read and before any top bit is cleared: the first `32n` are the naming keys, the next `16n` the check pads, the next `(k − 1) · L` the coefficients, and the last `16n` the own keys |
| `length` | integer | `L` |
| `block` | bytes | the shared block `B`, `L` bytes, with the top bit of each check pad cleared |
| `shards` | list | one object for each shard, shard 1 first |
| `negative` | list | cases for `unscramble` |

**Each shard:**

| Key | Type | Contents |
|---|---|---|
| `number` | integer | `j` |
| `K` | bytes | `K_j`, 32 bytes, as in the block |
| `s` | bytes | `s_j`, 16 bytes, as in the block, top bit cleared |
| `r` | bytes | `r_j`, 16 bytes, as in the file, top bit cleared |
| `tau` | bytes | `τ_j`, 16 bytes |
| `sigma` | bytes | `σ_j`, 16 bytes |
| `header` | bytes | `H_j`, 33 bytes |
| `file` | bytes | the whole shard file, `113 + L` bytes |

**Each negative case** gives `unscramble` files of which at least one isn't as scramble made it, files given in a way that must be refused, or honest shards in another order or subset, which must be accepted with nothing named. Its expected outcome is either a refusal, or a rebuild of the vector's own secret that names exactly the changed files that weren't left out as damaged:

| Key | Type | Contents |
|---|---|---|
| `name` | text | what the case checks |
| `given` | list | the files given to `unscramble`, in order |
| `skip_damaged` | true or false | whether `--skip-damaged` is given |
| `expect` | object | the outcome |

**Each file given** is an object with either `file`, or `shard` and what to do to that shard's file:

| Key | Type | Contents |
|---|---|---|
| `file` | bytes | a whole file, given as it is; an object with `file` has no other key |
| `shard` | integer | start from the `file` of the shard with this number |
| `vector` | integer | only with `shard`, when the shard is from another vector: that vector's position in `vectors`, counting from 0 |
| `edits` | list | changes, applied in order, each `{"offset": o, "bytes": b}`: write the bytes `b` over the file from offset `o`, where `o` plus the length of `b` is at most the file's length; absent means none |
| `cut` | integer | if present, keep only this many bytes, after the edits; at most the file's length |
| `checksum` | text | in every object with `shard`: `keep`, to leave the last 32 bytes as they are after the edits and the cut, or `recompute`, to set them to the SHA-256 of everything before them, as someone changing a file on purpose could; `recompute` only for a file of at least 32 bytes |

**The outcome:**

| Key | Type | Contents |
|---|---|---|
| `outcome` | text | `accepted` or `refused` |
| `error` | text | when refused: `not_shard`, `version`, `damaged`, `mixed`, `conflict`, `too_few`, `mismatch`, `disagree` or `format` (section 10) |
| `skipped` | positions | the damaged files left out with `--skip-damaged`, possibly none; in every outcome except `not_shard`, `version` and `damaged` |
| `used` | positions | when accepted: the `k` files rebuilt from |
| `named` | positions | when accepted: the files named, possibly none |
| `tried` | integer | when accepted, and for `mismatch` and `disagree`: how many rebuilds were made |
| `combinations` | integer | in the same cases: how many combinations there are, or 1,001 if there are more than 1,000 |
| `position` | integer | for `not_shard` and `version`: the first such file |
| `version` | integer | for `version`: that file's version byte |
| `damaged` | positions | for `damaged`: every damaged file |
| `first` | integer | for `mixed` and `conflict`: the first file not left out |
| `other` | integer | for `mixed` and `conflict`: the first file that differs from it |
| `field` | text | for `conflict`: `flags`, `k`, `n` or `length` |
| `required` | integer | for `too_few`: `k`, or 0 when no file is left |
| `made` | integer | for `too_few`: `n`, or 0 when no file is left |
| `numbers` | integer | for `too_few`: how many different numbers the candidates hold, or 0 when no file is left |
| `rebuilds` | list | for `disagree`: up to 4 objects, in the order tried, each with `used`, `confirmed` and `rejected`, which are lists of positions; every file not left out is in exactly one of `confirmed` and `rejected` |

An accepted case always gives back the vector's own secret: its kind, file name and content. So the outcome has no key for a secret, because format 3 must never accept any other.

**What a checker does.** For each vector, it lays out the block from the inputs and `randomness`, shares it, computes every `r`, `τ`, `σ`, header and file, and compares each, byte for byte, with the vector. It rebuilds the block from every combination of `k` shards, when there are at most 1,000; when there are more, it rebuilds from shards 1 to `k`, and then with each other shard in place of shard `k`, as scramble checks its work (section 10, step 7). It unscrambles all `n` files, in the order 1 to `n`, which must be accepted with `used` the first `k` positions, nothing named, `tried` 1 and nothing skipped. And it runs every negative case through the `unscramble` of section 10, step by step, and compares the whole outcome with `expect`. `scripts/check_shard_vectors.py` also checks that openxor's own file is what this section says in words: what each vector scrambles, its `k`, `n`, label, `Need` and `L`, how many negative cases each vector has, how they end and what the accepted ones name.

## References

- C. E. Shannon. Communication theory of secrecy systems. *Bell System Technical Journal* 28(4), 1949.
- G. S. Vernam. Cipher printing telegraph systems for secret wire and radio telegraphic communications. *Journal of the AIEE* 45, 1926.
- M. N. Wegman and J. L. Carter. New hash functions and their use in authentication and set equality. *Journal of Computer and System Sciences* 22, 1981.
- A. Shamir. How to share a secret. *Communications of the ACM* 22(11), 1979.
- D. J. Bernstein. The Poly1305-AES message-authentication code. *Fast Software Encryption*, 2005.
- U. Maurer. Secret key agreement by public discussion from common information. *IEEE Transactions on Information Theory* 39(3), 1993.
- A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. RFC 9106: Argon2 memory-hard function, 2021.
- M. S. Turan et al. NIST SP 800-90B: Recommendation for the entropy sources used for random bit generation, 2018.
- K. Nikitin et al. Reducing metadata leakage from encrypted files and communication with PURBs. *Proceedings on Privacy Enhancing Technologies*, 2019.
- Electronic Frontier Foundation. Long word list for passphrases, 2016.
- S. Müller. CPU Time Jitter Based Non-Physical True Random Number Generator (jitterentropy).
- H. Krawczyk. LFSR-based hashing and authentication. *CRYPTO*, 1994.
- R. Impagliazzo, L. A. Levin, M. Luby. Pseudo-random generation from one-way functions. *STOC*, 1989.
- Intel. Intel Digital Random Number Generator (DRNG) Software Implementation Guide.
- Arm. Arm Architecture Reference Manual for A-profile architecture (FEAT_RNG: RNDR, RNDRRS).

## Change log

- **Draft 0.5 · 30 November 2026.** Shard format 3 is specified and built, to deal with the weaknesses of format 2 reported in issue 16 by [SSBrouhard](https://github.com/SSBrouhard). openxor now writes and reads format 3, and refuses format 2. Format 3 hasn't been reviewed outside the project. New section 4.4: how format 3 checks shards with one-time MACs, the threat model, the anchor (a shard given that nobody else has read), three theorems with their bounds, the randomness they need, what format 3 doesn't protect, and the claims an outside cryptographer should check. Section 4.2: the bounds are `(L + 1) / 2^127` for a hash difference and `(L + 2) / 2^127` for one forgery, rather than `L / p`, because both `r` and `s` read `p` as 0. Section 4.3: points to 4.4. Sections 5 and 5.7: shards' random bytes include keys and pads, and format 3's check needs a stronger form of the min-entropy assumption. Section 10 rewritten for format 3: the shared block with a naming key and a check pad for each shard; the shard file with its own key, its own check and a naming check; the order the random bytes are read in, and `Need`; scramble step by step, with its self-check; every reason a shard file is refused, format 2 shards included; `unscramble` step by step, with repeats, the order combinations are tried in, every shard given having to confirm, naming, and every refusal; the arithmetic of GF(2^8) and of a rebuild, stated in full; what both commands say, which files the menu may leave out, and that it asks for a shard you kept once it has enough to rebuild; the label; measured times for scramble and unscramble on a 16 MB file; a short note on format 2 and why it was replaced; and a possible `--trust` option. Section 11: shard integrity rows for formats 3 and 2. Section 14: the limits of format 3. Open question 1: detection is answered under the anchor model, and robustness without an anchor stays open. Open question 6 and appendix A: the format 3 test vectors, which replace format 2's, their layout in A.4, a list of every shard, and a summary of the negative cases.
- **Draft 0.4.1 · 30 November 2026.** Shards don't yet stop people who hold them from changing what is rebuilt, as issue 16 showed, and a fix is being designed. Section 1: threshold sharing keeps a file secret, rather than safe. Section 10: the fingerprint shows only that the shards fit together; `unscramble` names shards that don't fit as not fitting, not as changed; and both weaknesses are described. Section 11: a shard integrity row, and the shards row is now about secrecy. Section 14: the same limit. Open question 1: a note on issue 16.
- **Draft 0.4 · 29 November 2026.** Shards are made from hardware randomness, like pads. Sections 3 and 4.3: the coefficients are made the same way as pads. Section 5 (introduction, 5.3, 5.5, 5.6 and 5.7): the health tests, mixing and the `--standard-randomness` rule cover `scramble` too. Section 10 rewritten: byte-exact tables for the shared block, how each byte is shared and the order of the coefficients; shard file format version 2, whose flags byte labels shards made from hardware randomness, and which `unscramble` shows; how long scrambling takes; and that a failed health test, a source that stops or Ctrl-C saves no shard files. Section 11: the shards row. Open question 1 covers the label, and open question 6 is answered for shards by the test vectors in appendix A.4. Section 5.1: a USB generator that doesn't open within 10 seconds stops openxor with the reason, and on a Mac a serial port's `/dev/cu.*` name should be used. Section 13: `release.json` is dated with the tagged commit's date, and the site build checks it.
- **Draft 0.3 · 29 November 2026.** Section 5 rewritten: hardware randomness is implemented, with timing jitter on every computer, `RDSEED` and `RNDRRS` where the system reports them, and an optional USB generator; each source's credited min-entropy; health test cutoffs for any rate, and start-up estimates; Toeplitz extraction sized by the leftover hash lemma; mixing; and what a user has to trust (open question 2 answered, open question 7 added). Sections 4.3 and 10: `scramble` and `unscramble` are implemented, with the shard format, how `scramble` checks every combination of shards, and that shards are not yet P = NP-proof while they come from the operating system's generator. Section 6.6: the vault lock. Section 7.3: long pasted lines. Section 8.1: what `generate` shows, and what it removes or restores when it fails. Section 8.4: `--out` is checked before any pad is used. Section 11: the pad randomness and shards rows. Section 13: the release workflow as built.
- **Draft 0.2 · 29 November 2026.** Appendix A: test vectors for the one-time MAC and the message format (open question 6). Section 5: the health tests' assumptions and cutoffs, and that `openxor generate` already runs them on the operating system's generator. Section 6.4: `openxor selftest` marks a slow unlock as a failed check rather than a warning. Section 6.5: the pickup code example has four words, as real codes do. Section 7.1: the type byte values and the byte order of the content length. Section 8.8: how the emergency wipe chooses the vault, that it checks the vault can be written to before asking for the words, and that a practice run says nothing was deleted. The interactive menu, the emergency wipe, the health tests and `openxor selftest` are implemented.
- **Draft 0.1.4 · 29 November 2026.** `make` renamed `generate`, which generates a pair of vaults (section 8.1).
- **Draft 0.1.3 · 29 November 2026.** `split` and `join` merged into `scramble` and `unscramble`, which make shards: two by default, both required, or any number with `--shards` and `--required` (section 10).
- **Draft 0.1.2 · 29 November 2026.** Added `scramble` and `unscramble`, and why there is no single-file password mode (section 10).
- **Draft 0.1.1 · 29 November 2026.** Argon2id settings decided: fixed for every vault, with a `selftest` warning and an optional `--harder` setting (open question 5). Test message for the vectors chosen.
- **Draft 0.1 · 29 November 2026.** First draft.
