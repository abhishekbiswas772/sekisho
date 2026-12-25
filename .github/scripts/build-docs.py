#!/usr/bin/env python3
"""Build the HTML pages of the docs site from the repository's Markdown files.

Writes docs/overview.html, policy.html, threat-model.html, changelog.html,
contributing.html and security.html next to docs/index.html. The Docs workflow
runs this before deploying GitHub Pages; run it locally after editing a page:

    python3 .github/scripts/build-docs.py           # write the pages
    python3 .github/scripts/build-docs.py --check   # fail if they are stale
    python3 -m http.server -d docs                  # preview on localhost:8000

Only the Python standard library is used.
"""
from __future__ import annotations

import html
import posixpath
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
REPO_URL = "https://github.com/abhishekbiswas772/sekisho"
BLOB_URL = f"{REPO_URL}/blob/main/"

# Source Markdown -> output page in docs/. Order here is the order in the nav.
PAGES = [
    {
        "source": "overview.html",
        "md": "README.md",
        "title": "Overview",
        "nav": "Overview",
        "tagline": "What Sekisho does, how well it works and how to add it to your project.",
        "description": "Overview of Sekisho: features, benchmark results, privacy and steps to add it to your project.",
        "skip_preamble": True,
        "lead": '<figure class="shot"><img src="assets/scan.svg" width="760" alt="Terminal: sekisho scan all finds a malicious skill, a command injection and an unpinned MCP server"></figure>',
    },
    {
        "source": "policy.html",
        "md": "docs/policy.md",
        "title": "Policy reference",
        "nav": "Policy reference",
        "tagline": "Every key, decision and argument constraint in a Sekisho policy file.",
        "description": "Reference for Sekisho policy files: top-level keys, tools, side effects, argument constraints and how to explain a decision.",
    },
    {
        "source": "operations.html",
        "md": "docs/operations.md",
        "title": "Install, update and run",
        "nav": "Install and run",
        "tagline": "Installing, updating, installed skills, MCP servers, other CI systems and services.",
        "description": "Sekisho documentation: install, update, scan installed skills, wrap MCP servers, CI systems and services.",
    },
    {
        "source": "agents.html",
        "md": "docs/agents.md",
        "title": "Coding agents, init and baselines",
        "nav": "Coding agents",
        "tagline": "Hooks for other coding agents, project setup and baselines.",
        "description": "Sekisho documentation: hooks for other coding agents, project setup and baselines.",
    },
    {
        "source": "limits.html",
        "md": "docs/limits.md",
        "title": "Limits, pauses, canary tokens and policy packs",
        "nav": "Limits",
        "tagline": "Session limits, the stop switch, canary tokens and ready-made policies.",
        "description": "Sekisho documentation: session limits, the stop switch, canary tokens and ready-made policies.",
    },
    {
        "source": "evidence.html",
        "md": "docs/evidence.md",
        "title": "Evidence, signed policies and inventory",
        "nav": "Evidence",
        "tagline": "Signed audit export, signed policies, memory writes and an inventory.",
        "description": "Sekisho documentation: signed audit export, signed policies, memory writes and an inventory.",
    },
    {
        "source": "typescript.html",
        "md": "docs/typescript.md",
        "title": "TypeScript and JavaScript scan",
        "nav": "TypeScript",
        "tagline": "What the TypeScript and JavaScript scan finds and misses.",
        "description": "Sekisho documentation: what the TypeScript and JavaScript scan finds and misses.",
    },
    {
        "source": "names.html",
        "md": "docs/names.md",
        "title": "Names and postal addresses",
        "nav": "Names",
        "tagline": "How to turn on names and addresses, and what is missed.",
        "description": "Sekisho documentation: how to turn on names and addresses, and what is missed.",
    },
    {
        "source": "threat-model.html",
        "md": "docs/threat-model.md",
        "title": "Threat model and limits",
        "nav": "Threat model",
        "tagline": "What Sekisho assumes, what holds without any detector, and what it does not do.",
        "description": "Sekisho threat model: assumptions, guarantees that hold without any detector, known limits, the Jev service and ACS coverage.",
    },
    {
        "source": "benchmarks.html",
        "md": "docs/benchmarks.md",
        "title": "Benchmark results",
        "nav": "Benchmarks",
        "tagline": "What the detectors catch and miss, on development sets and on blind sets.",
        "description": "Sekisho benchmark results: injection texts by language, skills, Python flaws, personal data, guard scenarios and speed.",
    },
    {
        "source": "commands.html",
        "md": "docs/commands.md",
        "title": "Command reference",
        "nav": "Commands",
        "tagline": "Every command and option.",
        "description": "Reference of all sekisho commands, options and defaults.",
    },
    {
        "source": "migration.html",
        "md": "docs/migration.md",
        "title": "Moving from 0.3",
        "nav": "Migration",
        "tagline": "What to check when you update from version 0.3.",
        "description": "What changes when you update Sekisho from version 0.3.",
    },
    {
        "source": "hindi.html",
        "md": "docs/hindi.md",
        "title": "हिंदी में शुरुआत",
        "nav": "हिंदी",
        "tagline": "इंस्टॉल, जाँच, पहरा और मंज़ूरी।",
        "description": "Sekisho quick start in Hindi: install, scan a project, guard an agent and approve calls.",
        "lang": "hi",
    },
    {
        "source": "changelog.html",
        "md": "CHANGELOG.md",
        "title": "Changelog",
        "nav": "Changelog",
        "tagline": "Release notes for Sekisho.",
        "description": "Release history of Sekisho.",
    },
    {
        "source": "contributing.html",
        "md": "CONTRIBUTING.md",
        "title": "Contributing",
        "nav": "Contributing",
        "tagline": "How to build, test and send changes to Sekisho.",
        "description": "How to contribute to Sekisho: local checks, rules for detectors and benchmarks, and the release process.",
    },
    {
        "source": "security.html",
        "md": "SECURITY.md",
        "title": "Security",
        "nav": "Security",
        "tagline": "How to report a vulnerability and what is in scope.",
        "description": "Sekisho security policy: private vulnerability reporting, scope and what is not a vulnerability.",
    },
]

NAV = [("index.html", "Guide")] + [(p["source"], p["nav"]) for p in PAGES]
MD_TO_PAGE = {p["md"]: p["source"] for p in PAGES}

FOOTER = (
    '<footer><div><p>Sekisho is Apache-2.0 licensed. '
    f'<a href="{REPO_URL}">Source on GitHub</a> · '
    f'<a href="{REPO_URL}/releases/latest">Releases</a></p></div></footer>'
)

COPY_SCRIPT = """<script>
for(const p of document.querySelectorAll('pre')){const d=document.createElement('div'),b=document.createElement('button');d.className='box';b.type='button';b.textContent='Copy';p.tabIndex=0;p.before(d);d.append(b,p);
b.onclick=async()=>{try{await navigator.clipboard.writeText(p.textContent);b.textContent='Copied'}catch{b.textContent='Select the text to copy'}setTimeout(()=>b.textContent='Copy',1500)}}
</script>"""

# A static version of the Mermaid flowchart in README.md, drawn with the page's colours.
FLOW_SVG = """<figure class="flow">
<svg viewBox="0 0 1080 440" role="img" aria-labelledby="flow-title">
<title id="flow-title">Skills, MCP configs and code pass through sekisho scan, then pre-push and the pull request gate, before reaching the agent. Web pages, files and tool results are screened on the way to the agent. Every agent tool call passes the Sekisho guard, which allows or modifies, asks, or denies.</title>
<defs><marker id="flow-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L8 4L0 8z" class="arrowhead"/></marker></defs>
<rect class="box" x="8" y="20" width="248" height="48" rx="6"/><text class="lbl" x="132" y="49" text-anchor="middle">Skills, MCP configs, code</text>
<rect class="box" x="8" y="136" width="248" height="48" rx="6"/><text class="lbl" x="132" y="165" text-anchor="middle">Web pages, files, tool results</text>
<rect class="box" x="372" y="20" width="196" height="48" rx="6"/><text class="lbl" x="470" y="49" text-anchor="middle">Pre-push and PR gate</text>
<circle class="box" cx="726" cy="86" r="40"/><text class="lbl" x="726" y="91" text-anchor="middle">Agent</text>
<path class="edge" d="M256 44H366" marker-end="url(#flow-arrow)"/><text class="elabel" x="311" y="35" text-anchor="middle">sekisho scan</text>
<path class="edge" d="M568 44L685 76" marker-end="url(#flow-arrow)"/>
<path class="edge" d="M256 160L682 93" marker-end="url(#flow-arrow)"/><text class="elabel" x="452" y="121" text-anchor="middle">screened</text>
<path class="edge" d="M726 126V216" marker-end="url(#flow-arrow)"/><text class="elabel" x="738" y="178">every tool call</text>
<polygon class="box" points="726,222 838,270 726,318 614,270"/><text class="lbl" x="726" y="275" text-anchor="middle">Sekisho guard</text>
<path class="edge" d="M726 318V340"/><path class="edge" d="M566 340H930"/>
<path class="edge" d="M566 340V370" marker-end="url(#flow-arrow)"/><text class="elabel" x="576" y="362">allow or modify</text>
<path class="edge" d="M726 340V370" marker-end="url(#flow-arrow)"/><text class="elabel" x="736" y="362">ask</text>
<path class="edge" d="M930 340V370" marker-end="url(#flow-arrow)"/><text class="elabel" x="940" y="362">deny</text>
<rect class="box" x="484" y="374" width="164" height="48" rx="6"/><text class="lbl" x="566" y="403" text-anchor="middle">Tools</text>
<rect class="box" x="681" y="374" width="90" height="48" rx="6"/><text class="lbl" x="726" y="403" text-anchor="middle">You</text>
<rect class="box" x="858" y="374" width="144" height="48" rx="6"/><text class="lbl" x="930" y="403" text-anchor="middle">Stopped</text>
</svg>
</figure>"""

LIST_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([^\s`]*)\s*$")
HR_RE = re.compile(r"^\s*([-*_])(\s*\1){2,}\s*$")
TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$")
RAW_HTML_RE = re.compile(
    r"^\s*</?(p|picture|source|img|div|table|thead|tbody|tr|td|th|figure|figcaption|details|summary|sub|sup|br|hr|section|center|a)\b",
    re.I,
)
ALERT_RE = re.compile(r"^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$", re.I)


def rewrite_url(url: str, source_md: str) -> str:
    """Turn a link from a Markdown file into a link that works on the docs site."""
    url = url.strip()
    if not url or url.startswith("#") or url.startswith("//") or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
        return url
    path, sep, frag = url.partition("#")
    if not path:
        return url
    norm = posixpath.normpath(posixpath.join(posixpath.dirname(source_md), path))
    if norm in MD_TO_PAGE:
        target = MD_TO_PAGE[norm]
    elif norm.startswith("docs/"):
        target = norm[len("docs/"):]
    else:
        target = BLOB_URL + norm
    return target + (f"#{frag}" if sep else "")


def rewrite_attrs(block: str, source_md: str) -> str:
    def repl(match: re.Match) -> str:
        attr, value = match.group(1), html.unescape(match.group(2))
        return f'{attr}="{html.escape(rewrite_url(value, source_md), quote=True)}"'

    return re.sub(r'\b(href|src|srcset)="([^"]*)"', repl, block)


def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text).lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_]+", "-", text).strip("-")
    return text or "section"


def render_inline(text: str, ctx: dict) -> str:
    stashed: list[str] = []

    def stash(fragment: str) -> str:
        stashed.append(fragment)
        return f"\x00{len(stashed) - 1}\x00"

    source_md = ctx["md"]

    text = re.sub(
        r"`([^`\n]+)`",
        lambda m: stash("<code>" + html.escape(m.group(1)) + "</code>"),
        text,
    )

    def image_repl(m: re.Match) -> str:
        alt = re.sub(r"<[^>]+>", "", m.group(1))
        alt_attr = html.escape(html.unescape(alt), quote=True)
        src = html.escape(rewrite_url(m.group(2), source_md), quote=True)
        return stash(f'<img src="{src}" alt="{alt_attr}" loading="lazy">')

    text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", image_repl, text)

    def link_repl(m: re.Match) -> str:
        href = html.escape(rewrite_url(m.group(2), source_md), quote=True)
        inner = render_inline(m.group(1), ctx)
        return stash(f'<a href="{href}">{inner}</a>')

    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link_repl, text)

    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"__(.+?)__", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"~~(.+?)~~", r"<del>\1</del>", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: stashed[int(m.group(1))], text)


def split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", s)]


def starts_block(lines: list[str], i: int) -> bool:
    line = lines[i]
    if HEADING_RE.match(line) or FENCE_RE.match(line) or HR_RE.match(line):
        return True
    if line.lstrip().startswith(">") or LIST_RE.match(line) or RAW_HTML_RE.match(line):
        return True
    if "|" in line and i + 1 < len(lines) and TABLE_SEP_RE.match(lines[i + 1]):
        return True
    return False


def render_blocks(lines: list[str], ctx: dict) -> str:
    out: list[str] = []
    i, n = 0, len(lines)
    skip_h1 = ctx.get("skip_h1", True)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        fence = FENCE_RE.match(line)
        if fence:
            marker, lang = fence.group(2), fence.group(3).lower()
            i += 1
            buf: list[str] = []
            close_re = re.compile(r"^\s*" + re.escape(marker[0]) + "{" + str(len(marker)) + r",}\s*$")
            while i < n and not close_re.match(lines[i]):
                buf.append(lines[i])
                i += 1
            if i < n:
                i += 1
            if lang == "mermaid" and ctx.get("mermaid"):
                out.append(ctx["mermaid"])
            else:
                cls = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
                code_html = html.escape("\n".join(buf))
                out.append(f"<pre><code{cls}>{code_html}</code></pre>")
            continue

        heading = HEADING_RE.match(line)
        if heading:
            level, content = len(heading.group(1)), heading.group(2)
            i += 1
            if level == 1 and skip_h1:
                continue
            inner = render_inline(content, ctx)
            slug = slugify(content)
            seen = ctx["ids"].get(slug, 0)
            ctx["ids"][slug] = seen + 1
            if seen:
                slug = f"{slug}-{seen + 1}"
            out.append(f'<h{level} id="{slug}">{inner}</h{level}>')
            continue

        if line.lstrip().startswith(">"):
            quoted: list[str] = []
            while i < n and lines[i].lstrip().startswith(">"):
                q = lines[i].lstrip()[1:]
                quoted.append(q[1:] if q.startswith(" ") else q)
                i += 1
            alert = ALERT_RE.match(quoted[0].strip())
            if alert:
                kind = alert.group(1).capitalize()
                inner = render_blocks(quoted[1:], ctx)
                out.append(f'<div class="warn"><p class="warn-title">{kind}</p>{inner}</div>')
            else:
                inner = render_blocks(quoted, ctx)
                out.append(f"<blockquote>{inner}</blockquote>")
            continue

        if HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        if "|" in line and i + 1 < n and TABLE_SEP_RE.match(lines[i + 1]):
            header = split_table_row(line)
            aligns: list[str | None] = []
            for cell in split_table_row(lines[i + 1]):
                left, right = cell.startswith(":"), cell.endswith(":")
                aligns.append("center" if left and right else "right" if right else "left" if left else None)
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                rows.append(split_table_row(lines[i]))
                i += 1
            parts = ['<div class="table-wrap"><table><thead><tr>']
            for idx, cell in enumerate(header):
                style = f' style="text-align:{aligns[idx]}"' if idx < len(aligns) and aligns[idx] else ""
                parts.append(f"<th{style}>{render_inline(cell, ctx)}</th>")
            parts.append("</tr></thead><tbody>")
            for row in rows:
                parts.append("<tr>")
                for idx in range(len(header)):
                    cell = row[idx] if idx < len(row) else ""
                    style = f' style="text-align:{aligns[idx]}"' if idx < len(aligns) and aligns[idx] else ""
                    parts.append(f"<td{style}>{render_inline(cell, ctx)}</td>")
                parts.append("</tr>")
            parts.append("</tbody></table></div>")
            out.append("".join(parts))
            continue

        if LIST_RE.match(line):
            list_html, i = render_list(lines, i, ctx)
            out.append(list_html)
            continue

        if RAW_HTML_RE.match(line):
            block: list[str] = []
            while i < n and lines[i].strip():
                block.append(lines[i])
                i += 1
            out.append(rewrite_attrs("\n".join(block), ctx["md"]))
            continue

        para = [line.strip()]
        i += 1
        while i < n and lines[i].strip() and not starts_block(lines, i):
            para.append(lines[i].strip())
            i += 1
        out.append(f"<p>{render_inline(' '.join(para), ctx)}</p>")

    return "\n".join(out)


def render_list(lines: list[str], start: int, ctx: dict) -> tuple[str, int]:
    first = LIST_RE.match(lines[start])
    assert first is not None
    base_indent = len(first.group(1).expandtabs(4))
    ordered = bool(re.match(r"\d", first.group(2)))
    items: list[list[str]] = []
    i, n = start, len(lines)

    while i < n:
        line = lines[i]
        m = LIST_RE.match(line)
        if m:
            indent = len(m.group(1).expandtabs(4))
            same_kind = bool(re.match(r"\d", m.group(2))) == ordered
            if indent == base_indent and same_kind:
                items.append([m.group(3)])
                i += 1
                continue
            if indent < base_indent:
                break
        if not line.strip():
            j = i
            while j < n and not lines[j].strip():
                j += 1
            if j >= n or not items:
                break
            nm = LIST_RE.match(lines[j])
            nindent = len(lines[j]) - len(lines[j].lstrip(" "))
            more = nm and len(nm.group(1).expandtabs(4)) == base_indent and bool(re.match(r"\d", nm.group(2))) == ordered
            if more or nindent > base_indent:
                items[-1].append("")
                i = j
                continue
            break
        indent = len(line) - len(line.lstrip(" "))
        if items and indent > base_indent:
            items[-1].append(line)
            i += 1
            continue
        break

    tag = "ol" if ordered else "ul"
    parts = [f"<{tag}>"]
    for item in items:
        item_lines = [item[0]]
        for extra in item[1:]:
            if extra.strip():
                indent = len(extra) - len(extra.lstrip(" "))
                item_lines.append(extra[min(indent, base_indent + 2):])
            else:
                item_lines.append("")
        inner = render_blocks(item_lines, ctx)
        if inner.startswith("<p>") and inner.endswith("</p>") and inner.count("<p>") == 1:
            inner = inner[3:-4]
        parts.append(f"<li>{inner}</li>")
    parts.append(f"</{tag}>")
    return "".join(parts), i


def render_page(page: dict) -> str:
    md = (ROOT / page["md"]).read_text(encoding="utf-8").replace("\r\n", "\n")
    if page.get("skip_preamble"):
        match = re.search(r"^## ", md, re.M)
        if match:
            md = md[match.start():]
    ctx = {"md": page["md"], "ids": {}, "mermaid": FLOW_SVG if page["source"] == "overview.html" else None}
    body = render_blocks(md.split("\n"), ctx)

    chunks = re.split(r'(?=<h2 id=")', body)
    sections: list[str] = []
    for chunk in chunks:
        chunk = chunk.strip()
        if chunk:
            sections.append(f"<section>\n{chunk}\n</section>")
    sections_html = "\n".join(sections)

    nav_links = []
    for href, label in NAV:
        current = ' aria-current="page"' if href == page["source"] else ""
        nav_links.append(f'<a href="{href}"{current}>{label}</a>')
    nav = "".join(nav_links)
    lead = f'\n{page["lead"]}' if page.get("lead") else ""
    title = html.escape(f'{page["title"]} · Sekisho')
    description = html.escape(page["description"], quote=True)

    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{page.get("lang", "en")}"><head><meta charset="utf-8">'
        f"<title>{title}</title>\n"
        f'<meta name="description" content="{description}">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<link rel="stylesheet" href="assets/docs.css">\n'
        "</head><body>\n"
        f'<!-- Generated from {page["md"]} by .github/scripts/build-docs.py. Edit the Markdown file, not this page. -->\n'
        f'<header class="hero short"><h1>{html.escape(page["title"])}</h1>\n'
        f'<p>{html.escape(page["tagline"])}</p></header>\n'
        f'<nav aria-label="Documentation"><div>{nav}</div></nav>\n'
        f'<main class="doc">{lead}\n{sections_html}\n</main>\n'
        f"{FOOTER}\n"
        f"{COPY_SCRIPT}\n"
        "</body></html>\n"
    )


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = 0
    for page in PAGES:
        target = DOCS / page["source"]
        content = render_page(page)
        if check:
            current = target.read_text(encoding="utf-8") if target.exists() else None
            if current != content:
                print(f"stale: docs/{page['source']} (run .github/scripts/build-docs.py)")
                stale += 1
        else:
            if not target.exists() or target.read_text(encoding="utf-8") != content:
                target.write_text(content, encoding="utf-8")
                print(f"wrote docs/{page['source']} from {page['md']}")
    if check:
        if stale:
            return 1
        print("docs pages are up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
