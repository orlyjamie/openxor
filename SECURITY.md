# Security policy

openxor is experimental and unaudited, and has no release yet. Reports of weaknesses are welcome all the same: finding them is how it gets better.

## Reporting a weakness

Report it privately on GitHub: open the repository's Security tab and choose **Report a vulnerability**, or go straight to <https://github.com/orlyjamie/openxor/security/advisories/new>. Only the maintainer can see the report.

Please don't open a public issue for a weakness that could hurt people using openxor. Ordinary bugs and questions can go in public issues as usual.

A good report says what goes wrong, which commit it affects, and the smallest steps or files that show it. The test vectors in appendix A of the [white paper](docs/whitepaper.md) are fine to build on.

## What happens next

- You'll get a reply within a week.
- Once a weakness is confirmed, the fix and the white paper's account of it are prepared together, and published with a GitHub security advisory.
- You're credited in the white paper's change log and in the advisory, under the name you choose, or not at all if you prefer.

## Scope

Everything in this repository is in scope:
- the command-line tool and the Go packages `mac`, `message`, `vault` and `shard`;
- hardware randomness and its health tests;
- the claims and arguments in the white paper;
- the release builds and the download checks on the website.

The limits listed in the README and in section 14 of the white paper aren't weaknesses, unless openxor does worse than they say.

## Supported versions

Until the first release, only the latest commit on `main` is supported.
