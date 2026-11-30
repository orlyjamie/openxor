<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-white.svg">
    <img src="assets/logo.svg" alt="openxor" width="420">
  </picture>
</p>

openxor is an open-source command-line toolkit and Go library for information-theoretically secure cryptography. It implements one-time pad encryption with one-time message authentication for messages and files, and threshold secret sharing for storage. None of these rely on a computational hardness assumption. Their security is proven mathematically rather than assumed, so it holds against quantum computers, new cryptanalysis or a proof that P = NP, provided the pads are truly random, never reused and kept secret.

The trade-off is key distribution. Before two parties can communicate, the pad has to travel physically on a removable drive: handed over in person, or posted or couriered in a tamper-evident bag. After that, only the scrambled messages and files travel over the network; the pad itself never does. Every byte sent uses up one byte of the pad, so a new drive has to be handed over or posted when it runs out.

> **openxor is experimental and has not been independently audited.** It is not a replacement for TLS, Signal or PGP in everyday use. The command-line tool is still being written, and there is no release yet. You can already generate a pair of vaults, send and read messages and files, scramble files into shards, and check a computer with `openxor selftest`. Pads and shards are made from hardware randomness on any computer: timing jitter everywhere, the processor's noise instruction where there is one, and a USB generator if you add one. Signed releases are still to come.

**Website:** [openxor.com](https://openxor.com) · [How it works](https://openxor.com/how) · [Walkthrough](https://openxor.com/walkthrough) · [White paper (draft)](docs/whitepaper.md)

## Features

- One-time pad encryption of text and files. Each pad byte is used once, then erased.
- One-time polynomial MACs (Wegman–Carter, mod 2¹²⁷ − 1) to detect any change in transit.
- Pads and shards made from hardware randomness on the computer you already have: timing jitter on every computer, `RDSEED` or `RNDRRS` where the processor has it, and a USB generator with `--rng`. Each source passes the NIST SP 800-90B health tests, goes through a Toeplitz extractor, and is mixed with the computer's own randomness. `openxor selftest` checks this computer's randomness and hardware sources, the published test results and how long unlocking takes.
- Offline key exchange on USB sticks, SSDs, hard drives and SD cards. Each vault is password-locked (Argon2id, AES-256).
- Files kept for yourself: `openxor scramble` turns a file, a folder or a typed secret into shards kept in different places: two by default, both required, or any number with `--shards` and `--required`. Every shard records whether hardware randomness made it, and `openxor unscramble` says so. Each shard also has its own one-time check, and `openxor unscramble` rebuilds the file only if every shard you give confirms it. If you keep one shard where nobody else can read it and give it with the others, the people holding the rest can't get a changed file past openxor, except with a chance far too small to matter.
- One program for macOS, Windows and Linux. No network code, checked for every system openxor is built for; no accounts, no telemetry.
- Go packages for use in other programs: `mac`, `message`, `shard` and `vault`.

## Planned features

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
| `openxor` | interactive menu: pick and unlock a vault, then send, read, generate a pair of vaults or check status; or scramble and unscramble, which need no vault; start here |
| `openxor generate` | generate a pair of vaults with matching pads made from hardware randomness: yours and your contact's. Without --size it picks a size that takes about 10 minutes; --rng PATH adds a USB generator; --standard-randomness allows pads without hardware randomness, labelled not P = NP-proof |
| `openxor open` | open a vault you were given: type its pickup code once, then choose your own password |
| `openxor send` | scramble a message or file for a contact |
| `openxor receive` | check, unscramble, then erase those pad bytes |
| `openxor status` | how much pad is left for each contact |
| `openxor scramble FILE` | turn a file, folder or typed secret into shards made from hardware randomness: two by default, both required. A typed secret or a small file takes a moment; for a big file, openxor says how long it will take before it starts. --rng PATH adds a USB generator; --standard-randomness allows shards without hardware randomness, labelled not P = NP-proof |
| `openxor scramble FILE --shards 3 --required 2` | three shards, any two rebuild the file |
| `openxor unscramble SHARD...` | rebuild a file, folder or typed secret from enough of its shards, if every shard you give confirms it with its own check, and show whether they are labelled as made from hardware randomness. It refuses damaged shards unless you add --skip-damaged |
| `openxor selftest` | check that openxor works on this computer: the published results, messages, vaults and erasing, the randomness health tests, the hardware randomness it finds and how fast it is (--rng PATH checks a USB generator), and how long unlocking takes |
| `openxor selftest --harder` | the same, but time unlocking with the --harder settings; run it on both computers before generating a pair of vaults with --harder |
| `openxor forget NAME` | erase a contact's pads for good |
| `openxor forget --no-preserve [--vault FILE] [--practice]` | emergency wipe of a whole vault without its password, confirmed by typing three random words and a 3-second countdown that any key cancels; --practice deletes nothing |

Run `openxor help` for every option.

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
- Shards keep a file secret. They stop the people holding some of them from changing it only if at least one shard you give `openxor unscramble` reached you without anyone else reading it, such as one you kept yourself. If every shard you give has been through someone else's hands, nothing stops them.
- One made-up or changed shard can be enough to make `openxor unscramble` refuse, because it doesn't guess which shard is bad. If every shard you give still confirms the rebuilt file, it rebuilds the file anyway, and points out any shard that fails a second check. A damaged shard makes it refuse too, unless you add `--skip-damaged`.
- Shards labelled "standard randomness" have no proven secrecy or checks. Section 4.4 of the white paper sets out why the checks of shards made from hardware randomness hold, but nobody outside the project has checked that argument yet.
- USB sticks, SSDs and SD cards can keep stray old copies of erased bytes. Destroy old drives physically.
- Malware on your computer beats any cipher. Use a machine you trust.

## Install (after the first release)

With Go installed:

```
go install openxor.com/cmd/openxor@latest
```

Prebuilt binaries for macOS, Windows and Linux, with fingerprints and signed build records, will be on the [download page](https://openxor.com/#download).

## Verifying downloads

GitHub Actions builds every release from a tagged commit on `main` whose tests passed (`.github/workflows/release.yml`). The same commit is built separately on a Linux, a macOS and a Windows machine, and the release is made only if all three produce byte-for-byte identical files. The workflow makes a draft release, and nothing is public until it is published by hand. There is no release yet. Each release will include:

- the six programs: `openxor-<version>-<os>-<arch>` for macOS (`darwin`), Linux (`linux`) and Windows (`windows`, ending in `.exe`), each for Intel/AMD (`amd64`) and ARM (`arm64`) processors;
- `SHA256SUMS`, the SHA-256 fingerprint of every program;
- `release.json`, the same files and fingerprints, which the download section of openxor.com shows.

To check a download, work out its fingerprint and compare it with the one in `SHA256SUMS` and on the download page:

```
shasum -a 256 openxor-0.1.0-darwin-arm64                     # macOS
sha256sum openxor-0.1.0-linux-amd64                          # Linux
certutil -hashfile openxor-0.1.0-windows-amd64.exe SHA256    # Windows
```

Each program also has a signed build record showing that GitHub Actions built it from this repository. Check it with the GitHub command-line tool:

```
gh attestation verify openxor-0.1.0-darwin-arm64 --repo orlyjamie/openxor
```

To rebuild a release yourself, you need Go and git (on Windows, type these into Git Bash):

```
git clone https://github.com/orlyjamie/openxor && cd openxor
git checkout v0.1.0
scripts/release.sh build 0.1.0 rebuilt
curl -fsSLO https://github.com/orlyjamie/openxor/releases/download/v0.1.0/SHA256SUMS
diff SHA256SUMS rebuilt/SHA256SUMS && echo "identical to the release"
```

The script uses the exact Go version named in `go.mod` (Go downloads it first if yours is different) and the same settings as the release workflow. It ignores Go settings saved on your computer, so the files come out byte-for-byte identical. Use Go from go.dev: a Go that a Linux distribution has patched may build different files even though it reports the same version.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/openxor/` | the command-line tool |
| `mac/` | the one-time MAC (white paper section 4.2) |
| `message/` | the message format and its `oxr:` and block encodings (section 7) |
| `vault/` | the locked vault file holding contacts and pads (sections 6, 8 and 9) |
| `shard/` | threshold secret sharing and the shard file format, for `scramble` and `unscramble` (sections 4.3 and 10), with its test vectors in `shard/testdata/vectors.json` (appendix A.4) |
| `internal/cli/` | the commands, the interactive menu and the emergency wipe |
| `internal/hwrand/` | hardware randomness: timing jitter, the processor's noise instruction and USB generators, their health tests, the Toeplitz extractor and the mixing (white paper section 5) |
| `internal/entropy/` | the NIST SP 800-90B health tests and min-entropy estimates, used on all randomness, the computer's standard randomness included |
| `internal/vectors/` | the published test vectors for the one-time MAC and the message format (white paper appendix A) and the test pad they are made from |
| `internal/words/` | the EFF long word list, for pickup codes and the emergency wipe's three words |
| `internal/pad/` | one-time pad primitives (XOR so far) |
| `docs/whitepaper.md` | the white paper: the design in full |
| `SECURITY.md` | how to report a weakness privately |
| `scripts/check_vectors.py` | checks the test vectors with a second implementation, written in Python from the white paper alone |
| `scripts/check_shard_vectors.py` | checks the shard test vectors with a second implementation, in Python, recomputing every byte of every shard, rebuilding from every combination of shards and running every negative case through its own unscramble; with `--self-test`, it checks on its own that forged or changed shards are refused |
| `scripts/check_extractor.py` | checks the extractor's known answers with a second implementation, in Python |
| `.github/workflows/test.yml` | tests on macOS, Windows and Linux, x64 and ARM, on every push |
| `.github/workflows/release.yml` | builds each release on Linux, macOS and Windows, checks the files are identical, and makes a draft GitHub release, only for a tagged commit on main whose tests passed |
| `scripts/release.sh` | builds the release files, so anyone can rebuild a release and compare fingerprints |
| `.github/workflows/tidy.yml` | run by hand to compute `go.mod` and `go.sum` on GitHub's machines |
| `site/` | the website: `index.html`, `how.html`, `walkthrough.html` |
| `site/art/` | line drawings used in the website's figures |
| `scripts/build_site.py` | builds the website into `dist/site/` with a strict Content-Security-Policy; `--release release.json` lists a release in the download section |

## Development

Tests run on GitHub Actions on six machines: macOS (Apple silicon and Intel), Windows (x64 and ARM) and Linux (x64 and ARM), plus a cross-build of every release target and a check that no networking package is built into openxor for any of them. On each machine, a "Hardware randomness" step logs the sources it finds, their estimates and their speed. A separate job checks the published test vectors, for messages and for shards, and the extractor's known answers with second implementations, written in Python. Nothing needs to run on your own machine.

The Go module path is `openxor.com`. The website tells Go where the code lives: `scripts/build_site.py` adds a `go-import` line to the home page and writes a small page for every public Go package, and CI checks both the live pages and a real `go install` on every push.

The website has no build dependencies. To publish it:

```
python3 scripts/build_site.py                          # once there is a release: --release release.json
wrangler pages deploy dist/site --project-name openxor --branch main
```

To make a release, tag a commit on main whose tests passed and push the tag (`git tag v0.1.0 <commit>` then `git push origin v0.1.0`). Look over the draft release on GitHub, press Publish release, then rebuild the site with that release's `release.json`.

## Reporting a weakness

Please report security weaknesses privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## Author and licence

An experimental personal project by Jamieson O'Reilly, released under the [Apache License 2.0](LICENSE).

The openxor logo is set in [Future Earth](https://fontstruct.com/fontstructions/show/477551) by V. Sarela, licensed under [CC BY-ND 3.0](https://creativecommons.org/licenses/by-nd/3.0/). The logo files in `assets/` and `site/favicon.svg` are not covered by the Apache License.
