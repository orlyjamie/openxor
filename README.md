<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-white.svg">
    <img src="assets/logo.svg" alt="openxor" width="420">
  </picture>
</p>

openxor is an open-source command-line toolkit and Go library for information-theoretically secure cryptography. It implements one-time pad encryption with one-time message authentication for messages and files, and threshold secret sharing for storage. None of these rely on a computational hardness assumption. Their security is proven mathematically rather than assumed, so it holds against quantum computers, new cryptanalysis or a proof that P = NP, provided the pads are truly random, never reused and kept secret.

The trade-off is key distribution. Before two parties can communicate, the pad has to travel physically on a removable drive: handed over in person, or posted or couriered in a tamper-evident bag. After that, only the scrambled messages and files travel over the network; the pad itself never does. Every byte sent uses up one byte of the pad, so a new drive has to be handed over or posted when it runs out.

> **openxor is experimental and has not been independently audited.** It is not a replacement for TLS, Signal or PGP in everyday use. The command-line tool is still being written, and there is no release yet. You can already generate a pair of vaults, send and read messages and files, and check a computer with `openxor selftest`. For now pads come from the computer's standard randomness, so openxor labels them "standard randomness: not P = NP-proof". Scrambling files into shards, hardware randomness and signed releases are still to come.

**Website:** [openxor.com](https://openxor.com) · [How it works](https://openxor.com/how) · [Walkthrough](https://openxor.com/walkthrough) · [White paper (draft)](docs/whitepaper.md)

## Features

- One-time pad encryption of text and files. Each pad byte is used once, then erased.
- One-time polynomial MACs (Wegman–Carter, mod 2¹²⁷ − 1) to detect any change in transit.
- Every pad byte passes the NIST SP 800-90B health tests, and `openxor selftest` checks this computer's randomness, the published test results and how long unlocking takes.
- Offline key exchange on USB sticks, SSDs, hard drives and SD cards. Each vault is password-locked (Argon2id, AES-256).
- One program for macOS, Windows and Linux. No network code, no accounts, no telemetry.
- Go packages for use in other programs: `mac`, `message` and `vault`.

## Planned features

- Pads generated from hardware randomness, mixed with the computer's own.
- Files kept for yourself: `openxor scramble` turns a file into shards kept in different places: two by default, both required, or any number with `--shards` and `--required`.
- One static binary for each system, built reproducibly, with signed build provenance.

## Why it exists

Almost all security online rests on the assumption that certain maths problems are too hard to solve. Nobody has proven that assumption, and most researchers expect it to hold. Whether P equals NP is the best-known open question about it.

If it turned out that P = NP, and a fast method came with the proof, the consequences would arrive all at once. HTTPS, VPNs, messaging apps, software update signatures and password vaults would stop being trustworthy, along with any traffic recorded in the years before. Nothing new could be set up securely online either, because the setup itself would run over the broken systems. You couldn't trust anything you received over the internet.

That is why openxor has to exist before it is needed. A one-time pad depends on bytes two people already share. Anyone who starts looking for a safe way to share them after public-key encryption has failed will find there isn't one left online.

This is preparation, not a prediction. P = NP may never be proven, and a proof may never come with a method fast enough to matter. If that's how it turns out, openxor will have cost a drive and an afternoon, and that is a good outcome too.

## Use cases

- **People who see each other now and then.** Colleagues, family members, a lawyer and a client: set up once when you meet, then exchange messages and files over any channel for years.
- **Someone far away.** Make both drives yourself and post or courier one in a tamper-evident bag. Send the pickup code separately, for example in a phone call. Nobody has to travel.
- **Files that must stay private for decades.** Contracts, medical or legal records, source material: anything someone could record today and try to read in ten or twenty years.
- **A channel prepared in advance.** If public-key encryption ever fails, people who already hold pads can keep communicating.
- **Files you keep yourself.** Scramble a recovery phrase, a password manager export or a signing key into shards kept in different places, with `openxor scramble`.

## How it works

openxor creates a pad, a big file of random bytes, and saves an identical copy on two drives. In fact it makes two pads per contact: one only for messages Jamie sends to Sam, the other only for messages Sam sends to Jamie.

1. **Generate.** Plug two drives into your computer: USB sticks, SSDs, SD cards, anything. openxor saves the same pads on both.
2. **Give.** Hand one drive to your contact in person, or post it in a tamper-evident bag. The pickup code goes separately: said out loud or in a phone call, never in the same parcel.
3. **Send.** openxor scrambles your message using the next unused bytes of the pad, about one per letter, and erases those bytes from your drive. You send the scrambled text any way you like, even as a public post.
4. **Read.** Your contact pastes the scrambled text into openxor, which unscrambles it with the same bytes from their drive, then erases them there too. No copy of those bytes exists any more, so that text can never be unscrambled again.
5. **Renew.** When the pad runs low, generate a new pair of vaults and hand over or post one again. openxor tells you how much is left.

The website's [how it works](https://openxor.com/how) page shows each step in diagrams, including several contacts on one drive and what happens if a drive is stolen.

## Commands

| Command | What it does |
|---|---|
| `openxor` | interactive menu: pick and unlock a vault, then send, read, generate a pair of vaults or check status; start here |
| `openxor generate` | generate a pair of vaults with matching pads: yours and your contact's |
| `openxor open` | open a vault you were given: type its pickup code once, then choose your own password |
| `openxor send` | scramble a message or file for a contact |
| `openxor receive` | check, unscramble, then erase those pad bytes |
| `openxor status` | how much pad is left for each contact |
| `openxor selftest` | check that openxor works on this computer: the published results, messages, vaults and erasing, the randomness health tests, and how long unlocking takes |
| `openxor selftest --harder` | the same, but time unlocking with the --harder settings; run it on both computers before generating a pair of vaults with --harder |
| `openxor forget NAME` | erase a contact's pads for good |
| `openxor forget --no-preserve [--vault FILE] [--practice]` | emergency wipe of a whole vault without its password, confirmed by typing three random words and a 3-second countdown that any key cancels; --practice deletes nothing |

Run `openxor help` for every option.

## Planned commands

| Command | What it does |
|---|---|
| `openxor scramble` | turn a file into shards: two by default, both required |
| `openxor scramble --shards 3 --required 2` | three shards, any two rebuild the file |
| `openxor unscramble` | rebuild a file from enough of its shards |

## What survives P = NP

| | today | fast P = NP |
|---|---|---|
| HTTPS / TLS | safe | readable |
| VPNs | safe | readable |
| Signal, PGP | safe | readable |
| Password vaults | safe | cracked |
| openxor messages and files | safe | safe |

The password lock on each drive is ordinary encryption (Argon2id, AES-256). It stops someone who finds your drive today, but not someone with a fast P = NP method who also has the drive. Keep the drive physically safe.

## Limits

- The pad has to travel physically, in person or by post. That is the whole point, and the whole cost.
- One byte of pad per byte sent. A gigabyte covers years of text, or one gigabyte-sized file.
- It hides what you say, not that you're talking or when.
- If someone steals your drive, they can read unread and future messages once they have your password, or without it if a fast P = NP method ever exists. Messages already read stay safe, because their pad bytes are erased.
- USB sticks, SSDs and SD cards can keep stray old copies of erased bytes. Destroy old drives physically.
- Malware on your computer beats any cipher. Use a machine you trust.

## Install (after the first release)

With Go installed:

```
go install openxor.com/cmd/openxor@latest
```

Prebuilt binaries for macOS, Windows and Linux, with fingerprints and signed build records, will be on the [download page](https://openxor.com/#download).

## Verifying downloads (planned)

GitHub Actions will build each release from a tagged commit, and each release will include:

- reproducible Go builds, so anyone can rebuild a release and get byte-identical files;
- a `SHA256SUMS` file and a signed build-provenance attestation for every binary;
- the release's file list and fingerprints, written into the website by the same workflow, so the site never shows hand-copied hashes.

To verify a download:

```
shasum -a 256 openxor-<version>-<os>-<arch>
gh attestation verify openxor-<version>-<os>-<arch> --repo orlyjamie/openxor
```

## Repository layout

| Path | Contents |
|---|---|
| `cmd/openxor/` | the command-line tool |
| `mac/` | the one-time MAC (white paper section 4.2) |
| `message/` | the message format and its `oxr:` and block encodings (section 7) |
| `vault/` | the locked vault file holding contacts and pads (sections 6, 8 and 9) |
| `internal/cli/` | the commands, the interactive menu and the emergency wipe |
| `internal/entropy/` | the NIST SP 800-90B health tests that `openxor generate` runs on its randomness |
| `internal/vectors/` | the published test vectors (white paper appendix A) and the test pad they are made from |
| `internal/words/` | the EFF long word list, for pickup codes and the emergency wipe's three words |
| `internal/pad/` | one-time pad primitives (XOR so far) |
| `docs/whitepaper.md` | the white paper: the design in full |
| `scripts/check_vectors.py` | checks the test vectors with a second implementation, written in Python from the white paper alone |
| `.github/workflows/test.yml` | tests on macOS, Windows and Linux, x64 and ARM, on every push |
| `.github/workflows/tidy.yml` | run by hand to compute `go.mod` and `go.sum` on GitHub's machines |
| `site/` | the website: `index.html`, `how.html`, `walkthrough.html` |
| `site/art/` | line drawings used in the website's figures |
| `scripts/build_site.py` | builds the website into `dist/site/` with a strict Content-Security-Policy |

## Development

Tests run on GitHub Actions on six machines: macOS (Apple silicon and Intel), Windows (x64 and ARM) and Linux (x64 and ARM), plus a cross-build of every release target. A separate job checks the published test vectors with a second implementation, written in Python from the white paper alone. Nothing needs to run on your own machine.

The Go module path is `openxor.com`. The website tells Go where the code lives: `scripts/build_site.py` adds a `go-import` line to the home page and writes a small page for every public Go package, and CI checks both the live pages and a real `go install` on every push.

The website has no build dependencies. To publish it:

```
python3 scripts/build_site.py
wrangler pages deploy dist/site --project-name openxor --branch main
```

## Author and licence

An experimental personal project by Jamieson O'Reilly, released under the [Apache License 2.0](LICENSE).

The openxor logo is set in [Future Earth](https://fontstruct.com/fontstructions/show/477551) by V. Sarela, licensed under [CC BY-ND 3.0](https://creativecommons.org/licenses/by-nd/3.0/). The logo files in `assets/` and `site/favicon.svg` are not covered by the Apache License.
