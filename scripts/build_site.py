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

With --release FILE, the download section lists that release: FILE is the
release.json that .github/workflows/release.yml attaches to every release. It is
checked the same way the workflow checks it, including, where this copy of the
repository has the release's commit, that its date is that commit's date, and
anything that could end the page's <script> block early is escaped. Without
--release, the page says "No release yet".

Usage: python3 scripts/build_site.py [--release release.json]
"""
import argparse
import base64
import datetime
import html as htmllib
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Optional

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "site"
OUT = ROOT / "dist" / "site"
PAGES = ["index.html", "how.html", "walkthrough.html", "whitepaper.html"]
WHITEPAPER = ROOT / "docs" / "whitepaper.md"

MODULE = "openxor.com"
REPO = "https://github.com/orlyjamie/openxor"
GO_META = (
    f'<meta name="go-import" content="{MODULE} git {REPO}">\n'
    f'<meta name="go-source" content="{MODULE} {REPO} {REPO}/tree/main{{/dir}} '
    f'{REPO}/blob/main{{/dir}}/{{file}}#L{{line}}">\n'
)
SKIP_DIRS = {".git", ".github", "dist", "site", "scripts", "internal", "testdata", "vendor"}

SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S)

# The download section's data block in site/index.html, which --release fills in.
RELEASE_BLOCK = '<script type="application/json" id="release">null</script>'

# What scripts/release.sh writes into release.json, in the order the download section
# lists the files: (os, processor, end of the file name).
RELEASE_FILES = [
    ("macOS", "Apple silicon", "darwin-arm64"),
    ("macOS", "Intel", "darwin-amd64"),
    ("Windows", "x64", "windows-amd64.exe"),
    ("Windows", "arm64", "windows-arm64.exe"),
    ("Linux", "x64", "linux-amd64"),
    ("Linux", "arm64", "linux-arm64"),
]
SEMVER = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?"


def script_hashes(html: str) -> list[str]:
    hashes = []
    for m in SCRIPT_RE.finditer(html):
        attrs = m.group("attrs")
        if "src=" in attrs or "application/json" in attrs:
            continue
        digest = hashlib.sha256(m.group("body").encode("utf-8")).digest()
        hashes.append("'sha256-" + base64.b64encode(digest).decode() + "'")
    return hashes


def commit_date(commit: str) -> Optional[str]:
    """The date of commit, as `git show -s --format=%cs` prints it, or None if git or this
    copy of the repository doesn't have the commit.

    The release workflow dates release.json this way, with the date of the commit it built
    rather than the day it ran, so that running it again writes the same release.json.
    """
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "show", "-s", "--format=%cs", commit + "^{commit}", "--"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    date = r.stdout.strip()
    if r.returncode != 0 or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date) is None:
        return None
    return date


def load_release(path: pathlib.Path) -> dict:
    """Read a release.json and refuse anything other than what the release workflow writes.

    These are the checks .github/workflows/release.yml makes before it attaches the file
    to a release: the same fields, file names, labels and order, with each value in the
    form scripts/release.sh writes it.
    """
    def need(ok: bool, what: str) -> None:
        if not ok:
            sys.exit(f"build_site.py: {path} is not a release.json from the release workflow: {what}")

    try:
        rel = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        sys.exit(f"build_site.py: could not read {path}: {e}")
    need(isinstance(rel, dict), "it is not a JSON object")
    need(sorted(rel) == ["built", "commit", "files", "go", "tag", "version"],
         "it must have exactly the fields version, tag, commit, built, go and files")
    need(all(isinstance(rel[k], str) for k in ("version", "tag", "commit", "built", "go")),
         "version, tag, commit, built and go must be text")
    version = rel["version"]
    need(re.fullmatch(SEMVER, version) is not None, f"version {version!r} does not look like 1.2.3 or 1.2.3-rc.1")
    need(rel["tag"] == "v" + version, f"tag must be v{version}")
    need(re.fullmatch(r"[0-9a-f]{7,40}", rel["commit"]) is not None, "commit is not a git commit ID")
    need(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", rel["built"]) is not None, "built is not a date such as 2026-12-01")
    try:
        datetime.date.fromisoformat(rel["built"])
    except ValueError:
        need(False, f"built {rel['built']!r} is not a real date")
    date = commit_date(rel["commit"])
    if date is None:
        print(f"build_site.py: commit {rel['commit']} isn't in this copy of the repository, so built "
              "wasn't checked against its date", file=sys.stderr)
    else:
        need(rel["built"] == date, f"built is {rel['built']}, but commit {rel['commit']} is dated {date}")
    need(re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", rel["go"]) is not None, "go is not a Go version such as go1.26.0")
    files = rel["files"]
    need(isinstance(files, list) and len(files) == len(RELEASE_FILES), f"files must list exactly {len(RELEASE_FILES)} files")
    for f, (os_name, arch, suffix) in zip(files, RELEASE_FILES):
        need(isinstance(f, dict) and sorted(f) == ["arch", "name", "os", "sha256", "size"],
             "each file must have exactly the fields os, arch, name, size and sha256")
        name = f"openxor-{version}-{suffix}"
        need((f["os"], f["arch"], f["name"]) == (os_name, arch, name), f"expected {os_name} {arch} {name} here")
        need(type(f["size"]) is int and f["size"] > 0, f"{name}: size must be a whole number of bytes")
        need(isinstance(f["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) is not None,
             f"{name}: sha256 must be 64 lowercase hex digits")
    return rel


def release_json(rel: object) -> str:
    """JSON for inside <script type="application/json">.

    The browser ends a script block at the first "</script", and "<!--" changes how it
    reads the rest, so "<", ">" and "&" are written as JSON escapes (and everything
    outside ASCII too). JSON.parse turns them back into the same text.
    """
    text = json.dumps(rel, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def slug(text: str) -> str:
    """GitHub-style heading anchor, so links in the Markdown work on both GitHub and the site."""
    text = re.sub(r"<[^>]+>", "", text).lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


def inline(text: str) -> str:
    """Escape, then render `code`, **bold**, *italic* and [links](url).

    Code is set aside first, so bold text and links can contain code."""
    codes: list[str] = []

    def keep(m: re.Match) -> str:
        codes.append("<code>" + htmllib.escape(m.group(1), quote=False) + "</code>")
        return f"\x00{len(codes) - 1}\x00"

    t = htmllib.escape(re.sub(r"`([^`]+)`", keep, text), quote=False)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![*\w])\*(?!\s)(.+?)(?<!\s)\*(?![*\w])", r"<em>\1</em>", t)
    t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{htmllib.escape(m.group(2))}">{m.group(1)}</a>', t)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], t)


def markdown(md: str) -> str:
    """A small Markdown renderer for the subset docs/whitepaper.md uses."""
    lines = md.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith("```"):
            i += 1; code = []
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i]); i += 1
            i += 1
            out.append("<pre><code>" + htmllib.escape("\n".join(code), quote=False) + "</code></pre>")
        elif m := re.match(r"(#{1,4}) (.*)", line):
            level, text = len(m.group(1)), inline(m.group(2))
            out.append(f'<h{level} id="{slug(m.group(2))}">{text}</h{level}>'); i += 1
        elif line.startswith("> "):
            quote = []
            while i < len(lines) and lines[i].startswith(">"):
                quote.append(lines[i][1:].strip()); i += 1
            out.append("<blockquote><p>" + inline(" ".join(quote)) + "</p></blockquote>")
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")]); i += 1
            head, body = rows[0], [r for r in rows[2:]]
            t = "<thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"
            t += "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in body) + "</tbody>"
            out.append(f'<div class="scroll"><table>{t}</table></div>')
        elif re.match(r"(- |\d+\. )", line):
            ordered = bool(re.match(r"\d+\. ", line)); items = []
            while i < len(lines) and re.match(r"(- |\d+\. )", lines[i]):
                items.append(re.sub(r"^(- |\d+\. )", "", lines[i])); i += 1
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{inline(x)}</li>" for x in items) + f"</{tag}>")
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"(#{1,4} |> |\||```|- |\d+\. )", lines[i]):
                para.append(lines[i].strip()); i += 1
            out.append("<p>" + inline(" ".join(para)) + "</p>")
    return "\n".join(out)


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
    parser = argparse.ArgumentParser(description="Build the website into dist/site/.")
    parser.add_argument("--release", metavar="FILE", type=pathlib.Path,
                        help="the release.json of the release the download section should list")
    args = parser.parse_args()
    release = load_release(args.release) if args.release else None

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    hashes: list[str] = []
    for page in PAGES:
        html = (SRC / page).read_text(encoding="utf-8")
        if page == "whitepaper.html":
            marker = "<!-- WHITEPAPER: the build replaces this line with docs/whitepaper.md rendered to HTML -->"
            assert marker in html, "whitepaper template is missing its marker"
            html = html.replace(marker, markdown(WHITEPAPER.read_text(encoding="utf-8")))
        if page == "index.html":
            html = html.replace('<meta charset="utf-8">\n', '<meta charset="utf-8">\n' + GO_META, 1)
            assert 'name="go-import"' in html, "could not add the go-import line to index.html"
            assert html.count(RELEASE_BLOCK) == 1, "index.html must have exactly one empty release block"
            if release is not None:
                filled = RELEASE_BLOCK.replace(">null<", ">" + release_json(release) + "<")
                html = html.replace(RELEASE_BLOCK, filled, 1)
        # Hash the scripts only now that the page is final, so the policy matches what is served.
        hashes += script_hashes(html)
        (OUT / page).write_text(html, encoding="utf-8")

    shutil.copy(SRC / "favicon.svg", OUT / "favicon.svg")
    shutil.copy(SRC / "og.png", OUT / "og.png")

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
    if release is None:
        print("download section: no release yet")
    else:
        print(f"download section: openxor {release['version']} ({release['tag']}, commit {release['commit']})")
    print(f"built {len(PAGES)} pages, {len(set(hashes))} script hashes, "
          f"go-import pages for: {', '.join([MODULE] + [MODULE + '/' + p for p in packages])} -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
