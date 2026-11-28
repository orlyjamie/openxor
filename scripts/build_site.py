#!/usr/bin/env python3
"""Build the website for Cloudflare Pages.

Copies site/*.html into dist/site/ and writes a _headers file with a strict
Content-Security-Policy. Every inline script is allowed by its SHA-256 hash, so
the pages can run only the exact scripts in this repo. JSON data blocks
(<script type="application/json">) are not executed and need no hash.

Usage: python3 scripts/build_site.py
"""
import base64
import hashlib
import pathlib
import re
import shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "site"
OUT = ROOT / "dist" / "site"
PAGES = ["index.html", "how.html", "walkthrough.html"]

SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S)


def script_hashes(html: str) -> list[str]:
    hashes = []
    for m in SCRIPT_RE.finditer(html):
        attrs = m.group("attrs")
        if "src=" in attrs or "application/json" in attrs:
            continue
        digest = hashlib.sha256(m.group("body").encode("utf-8")).digest()
        hashes.append("'sha256-" + base64.b64encode(digest).decode() + "'")
    return hashes


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    hashes: list[str] = []
    for page in PAGES:
        html = (SRC / page).read_text(encoding="utf-8")
        hashes += script_hashes(html)
        (OUT / page).write_text(html, encoding="utf-8")

    csp = "; ".join([
        "default-src 'none'",
        "script-src " + " ".join(sorted(set(hashes))),
        "style-src 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src https://api.github.com",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ])
    headers = "\n".join([
        "/*",
        "  Content-Security-Policy: " + csp,
        "  X-Content-Type-Options: nosniff",
        "  X-Frame-Options: DENY",
        "  Referrer-Policy: no-referrer",
        "  Cross-Origin-Opener-Policy: same-origin",
        "  Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()",
        "",
    ])
    (OUT / "_headers").write_text(headers, encoding="utf-8")
    print(f"built {len(PAGES)} pages, {len(set(hashes))} script hashes -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
