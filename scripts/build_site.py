#!/usr/bin/env python3
"""Build the website for Cloudflare Pages.

Copies site/*.html into dist/site/ and writes a _headers file with a strict
Content-Security-Policy. Every inline script is allowed by its SHA-256 hash, so
the pages can run only the exact scripts in this repo. JSON data blocks
(<script type="application/json">) are not executed and need no hash.

It also makes `go install openxor.com/...` work. Go asks
https://openxor.com/<package path>?go-get=1 where the code lives and reads a
go-import meta line from the page. The home page gets that line, and every public
Go package in the repo (any directory with .go files outside internal/) gets a
small page of its own at the same path.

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

MODULE = "openxor.com"
REPO = "https://github.com/orlyjamie/openxor"
GO_META = (
    f'<meta name="go-import" content="{MODULE} git {REPO}">\n'
    f'<meta name="go-source" content="{MODULE} {REPO} {REPO}/tree/main{{/dir}} '
    f'{REPO}/blob/main{{/dir}}/{{file}}#L{{line}}">\n'
)
SKIP_DIRS = {".git", ".github", "dist", "site", "scripts", "internal", "testdata", "vendor"}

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


def go_packages() -> list[str]:
    """Paths (relative to the repo root) of public directories that contain Go code."""
    found = []
    for d in sorted(p for p in ROOT.rglob("*") if p.is_dir()):
        rel = d.relative_to(ROOT)
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts):
            continue
        if any(f.suffix == ".go" and not f.name.endswith("_test.go") for f in d.iterdir()):
            found.append(rel.as_posix())
    return found


def package_page(path: str) -> str:
    import_path = f"{MODULE}/{path}"
    source = f"{REPO}/tree/main/{path}"
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        + GO_META
        + f'<meta http-equiv="refresh" content="0; url={source}">\n'
        + f"<title>{import_path}</title>\n</head>\n<body>\n"
        + f'<p><code>{import_path}</code> is part of openxor. Source: <a href="{source}">{source}</a></p>\n'
        + "</body>\n</html>\n"
    )


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    hashes: list[str] = []
    for page in PAGES:
        html = (SRC / page).read_text(encoding="utf-8")
        hashes += script_hashes(html)
        if page == "index.html":
            html = html.replace('<meta charset="utf-8">\n', '<meta charset="utf-8">\n' + GO_META, 1)
            assert 'name="go-import"' in html, "could not add the go-import line to index.html"
        (OUT / page).write_text(html, encoding="utf-8")

    shutil.copy(SRC / "favicon.svg", OUT / "favicon.svg")

    packages = go_packages()
    for path in packages:
        target = OUT / f"{path}.html"       # Cloudflare Pages serves /cmd/openxor from cmd/openxor.html
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(package_page(path), encoding="utf-8")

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
    print(f"built {len(PAGES)} pages, {len(set(hashes))} script hashes, "
          f"go-import pages for: {', '.join([MODULE] + [MODULE + '/' + p for p in packages])} -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
