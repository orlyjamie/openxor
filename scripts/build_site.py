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
import html as htmllib
import hashlib
import pathlib
import re
import shutil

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


def script_hashes(html: str) -> list[str]:
    hashes = []
    for m in SCRIPT_RE.finditer(html):
        attrs = m.group("attrs")
        if "src=" in attrs or "application/json" in attrs:
            continue
        digest = hashlib.sha256(m.group("body").encode("utf-8")).digest()
        hashes.append("'sha256-" + base64.b64encode(digest).decode() + "'")
    return hashes


def slug(text: str) -> str:
    """GitHub-style heading anchor, so links in the Markdown work on both GitHub and the site."""
    text = re.sub(r"<[^>]+>", "", text).lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


def inline(text: str) -> str:
    """Escape, then render `code`, **bold**, *italic* and [links](url)."""
    parts = re.split(r"(`[^`]+`)", text)
    out = []
    for part in parts:
        if part.startswith("`") and part.endswith("`") and len(part) > 1:
            out.append("<code>" + htmllib.escape(part[1:-1], quote=False) + "</code>")
            continue
        t = htmllib.escape(part, quote=False)
        t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"(?<![*\w])\*(?!\s)(.+?)(?<!\s)\*(?![*\w])", r"<em>\1</em>", t)
        t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{htmllib.escape(m.group(2))}">{m.group(1)}</a>', t)
        out.append(t)
    return "".join(out)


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
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    hashes: list[str] = []
    for page in PAGES:
        html = (SRC / page).read_text(encoding="utf-8")
        hashes += script_hashes(html)
        if page == "whitepaper.html":
            marker = "<!-- WHITEPAPER: the build replaces this line with docs/whitepaper.md rendered to HTML -->"
            assert marker in html, "whitepaper template is missing its marker"
            html = html.replace(marker, markdown(WHITEPAPER.read_text(encoding="utf-8")))
        if page == "index.html":
            html = html.replace('<meta charset="utf-8">\n', '<meta charset="utf-8">\n' + GO_META, 1)
            assert 'name="go-import"' in html, "could not add the go-import line to index.html"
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
    print(f"built {len(PAGES)} pages, {len(set(hashes))} script hashes, "
          f"go-import pages for: {', '.join([MODULE] + [MODULE + '/' + p for p in packages])} -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
