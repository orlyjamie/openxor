# openxor

One-time pads for two people who can meet once.

When two people meet in person, openxor fills two drives with the same truly random noise. After that, every message spends fresh pad bytes and wipes them. There's no key to solve, so it holds even if someone proves P = NP.

> **Status: experimental, and the code hasn't been written yet.** This repo holds the design and a mock of the website. Nothing has been audited, so don't rely on it where a mistake could put someone in danger.

## What's here

- `site/index.html`: the website (mock)
- `site/walkthrough.html`: an animated walkthrough of a first meeting

Open either file in a browser. Neither loads anything from the network unless you press "check these against GitHub" on the download section.

## Releases and verification (planned)

GitHub Actions will build each release from a tagged commit, and each release will include:

- reproducible Go builds, so anyone can rebuild a release and get byte-identical files;
- a `SHA256SUMS` file and a signed build-provenance attestation for every binary;
- the release's file list and fingerprints, written into `site/index.html` by the same workflow, so the website never shows hand-copied hashes.

To verify a download:

```
shasum -a 256 openxor-<version>-<os>-<arch>
gh attestation verify openxor-<version>-<os>-<arch> --repo orlyjamie/openxor
```

## Author

An experimental personal project by Jamieson O'Reilly.
