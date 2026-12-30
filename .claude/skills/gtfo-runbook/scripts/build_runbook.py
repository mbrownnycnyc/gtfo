"""Build a GTFO runbook: PlantUML diagrams -> HTML -> PDF (headless Edge/Chrome) -> page QA.

Usage (from a venv with requirements.txt installed):
    python -I build_runbook.py <RUNBOOK_X.md> [--plantuml plantuml.jar] [--browser PATH]
                               [--theme gtfo|antex|artrekha] [--fonts DIR] [--draft] [--no-qa]

- Look: the console design system (Obsidian Command, obsidian.css next to this file). Every `##`
  section is themed: GTFO purple when its heading names GTFO (or carries `{.gtfo}`), ARTREKHA red when
  it names ARTREKHA or ARTEX (`{.artrekha}`), ANTEX blue when it names only ANTEX (`{.antex}`), else
  `--theme` (default gtfo). An `###`
  subsection whose theme differs from its section is boxed in its own colours.
- Fonts: Inter, JetBrains Mono and Space Grotesk from the repo's node_modules/@fontsource (self-hosted,
  no font requests); falls back to system fonts. Override with --fonts <@fontsource dir>.
- Diagrams: <md dir>/diagrams/*.puml are rendered to PNG when --plantuml is given and the PNG is
  missing or older than its source or the shared obsidian*.iuml theme (needs java on PATH).
- Unfilled template values (`<FILL: ...>` in Markdown, `{{NAME}}` in diagrams) stop the build unless
  --draft is given, so a half-written runbook is never printed as a finished one. So does a
  `### G<n>` gate section without the labels Pass condition, Fail condition and Failure tolerance.
- QA: pages are rendered to <md dir>/.qa/<name>/pageN.png plus sheet.png (needs pypdfium2 + pillow).
"""
import argparse
import html as htmllib
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import markdown

HERE = Path(__file__).resolve().parent
BROWSER_NAMES = ("msedge", "microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable",
                 "chromium", "chromium-browser", "chrome")
BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/microsoft-edge", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]
# Lucide-style marks, as in the consoles: ANTEX shield, ARTREKHA bicorne (small rendering).
SVG = 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"'
SHIELD = f'<svg {SVG}><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>'
BICORNE = (f'<svg {SVG}><path d="M1.9 15.6 C3.8 14.2 6 7.4 11.9 6.5 C17.9 7.4 20.1 14.2 22.1 15.6"/>'
           '<path d="M1.5 15.6 C4.4 14.5 7.3 10.2 11.9 10.1 C16.5 10.2 19.6 14.5 22.5 15.6 C17.7 17 6.3 17 1.5 15.6Z"/>'
           '<circle cx="10.6" cy="10.4" r="1.6"/><path d="M10.2 12 L9.2 16.2"/></svg>')
FENCE = (f'<svg {SVG}><path d="M4 3 2 5v15c0 .6.4 1 1 1h2c.6 0 1-.4 1-1V5Z"/><path d="M6 8h4M6 18h4"/>'
         '<path d="m12 3-2 2v15c0 .6.4 1 1 1h2c.6 0 1-.4 1-1V5Z"/><path d="M14 8h4M14 18h4"/>'
         '<path d="m20 3-2 2v15c0 .6.4 1 1 1h2c.6 0 1-.4 1-1V5Z"/></svg>')
PURPLE = re.compile(r"\bGTFO\b")
RED = re.compile(r"ARTREKHA|\bARTEX\b")
BLUE = re.compile(r"\bANTEX\b")
FONTS = [("Inter", "inter", (400, 500, 600, 700)), ("JetBrains Mono", "jetbrains-mono", (400, 500, 600, 700)),
         ("Space Grotesk", "space-grotesk", (500, 600, 700))]


def render_diagrams(ddir: Path, jar: str | None) -> None:
    if not jar or not ddir.is_dir():
        return
    theme_mtime = max((p.stat().st_mtime for p in ddir.glob("obsidian*.iuml")), default=0)
    stale = [p for p in ddir.glob("*.puml") if not p.with_suffix(".png").exists()
             or p.with_suffix(".png").stat().st_mtime < max(p.stat().st_mtime, theme_mtime)]
    if stale:
        subprocess.run(["java", "-jar", jar, "-tpng", "-Sdpi=140", *map(str, stale)], check=True)
        print(f"rendered {len(stale)} diagram(s)")


def font_css(explicit: str | None) -> str:
    root = Path(explicit) if explicit else next((p / "node_modules" / "@fontsource" for p in HERE.parents
                                                  if (p / "node_modules" / "@fontsource").is_dir()), None)
    if not root or not root.is_dir():
        print("fonts: @fontsource not found, using system fonts")
        return ""
    rules = []
    for family, pkg, weights in FONTS:
        for w in weights:
            f = root / pkg / "files" / f"{pkg}-latin-{w}-normal.woff2"
            if f.exists():
                rules.append(f"@font-face {{ font-family: '{family}'; font-weight: {w}; font-style: normal; src: url('{f.as_uri()}') format('woff2'); }}")
    print(f"fonts: {len(rules)} faces from {root}")
    return "\n".join(rules)


def theme_of(tag: str) -> str | None:
    cls = re.search(r'class="([^"]*)"', tag)
    for name in ("gtfo", "artrekha", "antex"):
        if cls and name in cls.group(1).split():
            return name
    text = htmllib.unescape(re.sub(r"<[^>]+>", "", tag))
    return "gtfo" if PURPLE.search(text) else "artrekha" if RED.search(text) else "antex" if BLUE.search(text) else None


def themed(body: str, default: str) -> str:
    """Wrap each top-level ## section in <section class="theme-X">, and box ### subsections whose theme
    differs. Depth-aware: an h2 inside a top-level div (e.g. .landscape) starts its section at that div."""
    cuts, subs, depth, top = [], [], 0, 0
    for m in re.finditer(r"<div\b[^>]*>|</div>|<h2\b[^>]*>.*?</h2>|<h3\b[^>]*>.*?</h3>", body, re.S):
        t = m.group(0)
        if t.startswith("<div"):
            top = m.start() if depth == 0 else top
            depth += 1
        elif t == "</div>":
            depth -= 1
        elif t.startswith("<h2"):
            cuts.append((m.start() if depth == 0 else top, theme_of(t) or default))
        elif depth == 0:
            subs.append((m.start(), theme_of(t)))
    if not cuts:
        return f'<section class="theme-{default}">{body}</section>'
    bounds = [(0, default)] + cuts if cuts[0][0] > 0 else cuts
    out = []
    for i, (start, sec_theme) in enumerate(bounds):
        end = bounds[i + 1][0] if i + 1 < len(bounds) else len(body)
        chunk = body[start:end]
        inner = [(s - start, th) for s, th in subs if start <= s < end]
        if inner:
            pieces, last = [], 0
            for j, (s, th) in enumerate(inner):
                e = inner[j + 1][0] if j + 1 < len(inner) else len(chunk)
                pieces.append(chunk[last:s])
                part = chunk[s:e]
                pieces.append(f'<div class="sub theme-{th}">{part}</div>' if th and th != sec_theme else part)
                last = e
            pieces.append(chunk[last:])
            chunk = "".join(pieces)
        out.append(f'<section class="theme-{sec_theme}">{chunk}</section>')
    return "".join(out)


def header(title: str, default: str) -> str:
    brand = {"gtfo": "GTFO", "artrekha": "ARTREKHA"}.get(default, "ANTEX")
    raven = (HERE / "brand" / f"{default}.png").as_uri()
    kind = re.search(r"\b(INTERNAL|EXTERNAL|DEPLOYMENT|UPGRADE)\b", title.upper())
    crumbs = f'runbook &gt; <b>{kind.group(1).lower() if kind else "deployment"}</b>'
    return (f'<div class="oc-header"><img class="oc-raven" src="{raven}" alt="">'
            f'<span class="oc-brand">{brand}</span>'
            f'<span class="oc-crumbs">{crumbs}</span><span class="oc-pair">'
            f'<span class="oc-chip theme-antex">{SHIELD}ANTEX</span>'
            f'<span class="oc-chip theme-gtfo">{FENCE}GTFO</span></span></div>')


def to_html(md: Path, default: str, fonts: str | None) -> Path:
    text = md.read_text(encoding="utf-8")
    body = markdown.markdown(text, extensions=["tables", "pymdownx.superfences", "md_in_html", "attr_list", "sane_lists"])

    def swap(m: re.Match) -> str:
        src = m.group(1)
        return m.group(0) if (md.parent / src).exists() else f'<div class="placeholder">Diagram not rendered yet: {src}</div>'
    body = re.sub(r'<img[^>]*src="(diagrams/[^"]+\.png)"[^>]*>', swap, body)
    body = body.replace("<li>[x] ", '<li><input type="checkbox" disabled> ')
    title = (re.search(r"^# (.+)$", text, re.M) or [None, md.stem])[1]
    css = font_css(fonts) + "\n" + (HERE / "obsidian.css").read_text(encoding="utf-8")
    page = header(title, default) + themed(body, default)
    out = md.with_suffix(".html")
    out.write_text(f"<!doctype html><html><head><meta charset='utf-8'><title>{htmllib.escape(title)}</title><style>{css}</style></head>"
                   f"<body class='theme-{default}'>{page}</body></html>", encoding="utf-8")
    holes = body.count('class="placeholder"')
    print(f"wrote {out} ({holes} diagram placeholder(s))")
    return out


def to_pdf(html: Path, browser: str | None) -> Path:
    exe = browser or next((b for b in BROWSERS if Path(b).exists()), None) or next(filter(None, map(shutil.which, BROWSER_NAMES)), None)
    if not exe:
        sys.exit("no Edge/Chrome/Chromium found: pass --browser PATH")
    pdf = html.with_suffix(".pdf")
    if pdf.exists():
        pdf.unlink()
    subprocess.run([exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", "--allow-file-access-from-files",
                    f"--print-to-pdf={pdf}", html.resolve().as_uri()], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    last, deadline = -1, time.time() + 90
    while time.time() < deadline:  # the browser may return before the file is flushed
        size = pdf.stat().st_size if pdf.exists() else -1
        if size > 0 and size == last:
            break
        last = size
        time.sleep(1)
    if not pdf.exists() or pdf.stat().st_size == 0:
        sys.exit(f"PDF was not written: {pdf}")
    print(f"wrote {pdf} ({pdf.stat().st_size // 1024} KB)")
    return pdf


def qa(pdf: Path) -> None:
    try:
        import pypdfium2 as pdfium
        from PIL import Image
    except ImportError:
        print("QA skipped (pypdfium2/pillow not installed)")
        return
    qdir = pdf.parent / ".qa" / pdf.stem
    qdir.mkdir(parents=True, exist_ok=True)
    doc = pdfium.PdfDocument(str(pdf))
    pages = []
    for i in range(len(doc)):
        p = qdir / f"page{i + 1}.png"
        doc[i].render(scale=1.1).to_pil().save(p)
        pages.append(p)
    thumbs = [Image.open(p) for p in pages]
    thumbs = [t.resize((t.width * 260 // t.height, 260)) for t in thumbs]
    cols = 6
    cw = max(t.width for t in thumbs) + 10
    sheet = Image.new("RGB", (cw * min(cols, len(thumbs)), 270 * ((len(thumbs) + cols - 1) // cols)), "white")
    for i, t in enumerate(thumbs):
        sheet.paste(t, ((i % cols) * cw, (i // cols) * 270))
    sheet.save(qdir / "sheet.png")
    print(f"QA: {len(pages)} pages -> {qdir / 'sheet.png'}")


GATE_LABELS = ("Pass condition", "Fail condition", "Failure tolerance")


def gates_missing_verdicts(text: str) -> list[tuple[str, list[str]]]:
    """Every `### G<n>` gate section must carry all three verdict labels (outside code blocks)."""
    out, name, body, inpre = [], None, [], False

    def close() -> None:
        if name:
            joined = "\n".join(body).lower()
            miss = [lb for lb in GATE_LABELS if lb.lower() + ":" not in joined.replace("**", "")]
            if miss:
                out.append((name, miss))

    for line in text.splitlines():
        if line.strip().startswith("```"):
            inpre = not inpre
            continue
        if not inpre and re.match(r"#{1,3} ", line):
            close()
            m = re.match(r"### (G\d+)\b", line)
            name, body = (m.group(1) if m else None), []
        elif name and not inpre:
            body.append(line)
    close()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("md", type=Path)
    ap.add_argument("--plantuml", default=os.environ.get("PLANTUML_JAR"))
    ap.add_argument("--browser")
    ap.add_argument("--theme", choices=["gtfo", "antex", "artrekha"], default="gtfo", help="theme of sections that name neither product")
    ap.add_argument("--fonts", help="@fontsource directory (default: nearest node_modules/@fontsource)")
    ap.add_argument("--draft", action="store_true", help="allow <FILL: ...> / {{NAME}} placeholders")
    ap.add_argument("--no-qa", action="store_true")
    a = ap.parse_args()
    md = a.md.resolve()
    holes = re.findall(r"<FILL:[^>]*>", md.read_text(encoding="utf-8"))
    for puml in (md.parent / "diagrams").glob("*.puml"):
        holes += [f"{puml.name}: {h}" for h in re.findall(r"\{\{[A-Z0-9_]+\}\}", puml.read_text(encoding="utf-8"))]
    if holes and not a.draft:
        sys.exit(f"{len(holes)} unfilled value(s), e.g. {holes[0]} - fill them or pass --draft")
    # A code line that wraps in the PDF pastes back as two lines, which breaks commands (a newline
    # inside a quoted ssh command runs as two remote commands). Warn so they get split with variables.
    # Runs of spaces inside a code line (alignment padding) are worse: PDF text extraction treats the
    # gap as a column break, so `$E    = 'x'` pastes as `$E` and `= 'x'` on separate lines. Refused.
    inpre, long_lines, padded = False, [], []
    for i, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip().startswith("```"):
            inpre = not inpre
        elif inpre and len(line.strip()) > 92:
            long_lines.append(i)
        if inpre and not line.strip().startswith("```") and "  " in line.strip():
            padded.append(i)
    if long_lines:
        print(f"WARN: {len(long_lines)} code line(s) over 92 chars will wrap and break on paste: "
              f"lines {', '.join(map(str, long_lines[:12]))}")
    if padded and not a.draft:
        sys.exit(f"{len(padded)} code line(s) contain runs of spaces, which break on paste from the PDF "
                 f"(lines {', '.join(map(str, padded[:12]))}): use single spaces, no alignment padding")
    bad_gates = gates_missing_verdicts(md.read_text(encoding="utf-8"))
    if bad_gates and not a.draft:
        sys.exit("gate section(s) missing required labels (Pass condition / Fail condition / Failure "
                 "tolerance): " + "; ".join(f"{g}: {', '.join(m)}" for g, m in bad_gates))
    render_diagrams(md.parent / "diagrams", a.plantuml)
    pdf = to_pdf(to_html(md, a.theme, a.fonts), a.browser)
    if not a.no_qa:
        qa(pdf)


if __name__ == "__main__":
    main()
