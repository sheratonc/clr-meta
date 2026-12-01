#!/usr/bin/env python3
"""Draws docs/banner.svg and docs/how-it-works.svg from real clr-meta output
on tests/fixtures/sample.dll, so every number in them comes from a run.

    python3 docs/make_svgs.py target/release/clr-meta
"""

import re
import subprocess
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "tests" / "fixtures" / "sample.dll"

FONT = ("ui-monospace, 'JetBrains Mono', 'Cascadia Code', SFMono-Regular, "
        "Consolas, 'Liberation Mono', Menlo, monospace")
BG, PANEL, CARD, BORDER, GRID = "#0d1117", "#010409", "#161b22", "#30363d", "#21262d"
FG, TEXT, MUTED, DIM = "#e6edf3", "#c9d1d9", "#8b949e", "#6e7681"
ACCENT = "#56d4dd"
BLUE, GREEN, YELLOW, PURPLE, ORANGE, PINK = "#79c0ff", "#7ee787", "#e3b341", "#d2a8ff", "#ffa657", "#f778ba"
SGR = {"31": "#ff7b72", "32": GREEN, "33": YELLOW, "34": BLUE, "35": PURPLE, "36": ACCENT}
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def run(binary, *args):
    out = subprocess.run([binary, *args, str(FIXTURE)], capture_output=True, check=True)
    return out.stdout.decode("utf-8")


def grab(pattern, text):
    m = re.search(pattern, text, re.M)
    if not m:
        sys.exit(f"pattern not found in clr-meta output: {pattern}")
    return m.groups()


def runs(line, base=TEXT):
    """(text, color, bold) runs of a line with ANSI SGR codes."""
    out, color, bold, pos = [], base, False, 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            out.append((line[pos:m.start()], color, bold))
        for code in (m.group(1) or "0").split(";"):
            if code == "0":
                color, bold = base, False
            elif code == "1":
                bold = True
            elif code == "2":
                color = DIM
            elif code in SGR:
                color = SGR[code]
        pos = m.end()
    if pos < len(line):
        out.append((line[pos:], color, bold))
    return out


def tspans(parts):
    return "".join(
        f'<tspan fill="{c}"{" font-weight=\"700\"" if b else ""}>{escape(t)}</tspan>' for t, c, b in parts
    )


def text(x, y, s, size=12, fill=TEXT, anchor="start", bold=False, extra=""):
    weight = ' font-weight="700"' if bold else ""
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" text-anchor="{anchor}"{weight}{extra} '
            f'xml:space="preserve">{escape(s)}</text>')


def frame(width, height, defs=""):
    return f"""  <defs>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#1c2128"/></pattern>
    <linearGradient id="edge" x1="0" x2="1"><stop offset="0" stop-color="{ACCENT}"/><stop offset="0.6" stop-color="{ACCENT}" stop-opacity="0.35"/><stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></linearGradient>
    <clipPath id="card"><rect width="{width}" height="{height}" rx="16"/></clipPath>{defs}
  </defs>
  <g clip-path="url(#card)">
    <rect width="{width}" height="{height}" fill="{BG}"/>
    <rect width="{width}" height="{height}" fill="url(#dots)"/>
    <rect width="{width}" height="3" fill="url(#edge)"/>
  </g>
  <rect x="0.75" y="0.75" width="{width - 1.5}" height="{height - 1.5}" rx="15.5" fill="none" stroke="{BORDER}" stroke-width="1.5"/>"""


# ---- banner -------------------------------------------------------------------

def banner(binary):
    summary = run(binary, "--color", "always", "--summary").splitlines()
    plain = [ANSI.sub("", l) for l in summary]
    wanted = ["CLR header", "  runtime version", "  flags", "  metadata ", "Metadata root",
              "  signature", "  version", "Streams (", "  name ", "  #~", "  #Strings", "  #US",
              "  #GUID", "  #Blob"]
    lines = []
    for w in wanted:
        idx = next(i for i, p in enumerate(plain) if p.startswith(w))
        lines.append(summary[idx])

    W, H = 1200, 340
    css = ".r { opacity: 0; animation: show 0.25s ease-out forwards; }\n    @keyframes show { to { opacity: 1; } }\n    "
    css += " ".join(f".r{i} {{ animation-delay: {0.5 + 0.09 * i:.2f}s; }}" for i in range(len(lines)))
    css += ("\n    @keyframes blink { 0%, 49% { opacity: 1; } 50%, 100% { opacity: 0; } }"
            "\n    .cursor { animation: blink 1.1s step-end infinite; }"
            "\n    @media (prefers-reduced-motion: reduce) { .r { animation: none; opacity: 1; } .cursor { animation: none; } }")
    chips = [("Rust", "#dea584", 78), ("Windows", BLUE, 104), ("Linux", "#fcc624", 88), ("macOS", TEXT, 88)]
    chip_svg, x = [], 64
    for label, dot, w in chips:
        chip_svg.append(
            f'<g transform="translate({x} 266)"><rect width="{w}" height="30" rx="15" fill="{CARD}" stroke="{BORDER}"/>'
            f'<circle cx="18" cy="15" r="5" fill="{dot}"/><text x="31" y="20" class="mono" font-size="14" fill="{TEXT}">{label}</text></g>')
        x += w + 10
    rows = []
    for i, line in enumerate(lines):
        n = len(ANSI.sub("", line))
        rows.append(f'<text x="650" y="{96 + 15.2 * i:.1f}" class="mono r r{i}" font-size="11.8" '
                    f'textLength="{n * 7.1:.1f}" lengthAdjust="spacing" xml:space="preserve">{tspans(runs(line))}</text>')
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title desc">
  <title id="title">clr-meta</title>
  <desc id="desc">Read .NET assembly metadata straight from the bytes: types, signatures, references and IL.</desc>
  <style>
    .mono {{ font-family: {FONT}; }}
    {css}
  </style>
{frame(W, H)}
  <text x="64" y="92" class="mono" font-size="13.5" letter-spacing="2.2" fill="{ACCENT}">ECMA-335 · .NET METADATA READER</text>
  <text x="61" y="168" class="mono" font-size="64" font-weight="700" fill="{FG}">clr-meta</text>
  <text x="64" y="212" class="mono" font-size="19" fill="{MUTED}">.NET assemblies read straight from the</text>
  <text x="64" y="240" class="mono" font-size="19" fill="{MUTED}">bytes, no runtime required.<tspan class="cursor" fill="{ACCENT}"> &#9608;</tspan></text>
  {chr(10).join("  " + c for c in chip_svg).strip()}
  <rect x="628" y="30" width="536" height="282" rx="10" fill="{PANEL}" stroke="{GRID}" stroke-width="1.5"/>
  <text x="650" y="57" class="mono" font-size="12.5"><tspan fill="{GREEN}">$</tspan><tspan fill="{MUTED}"> clr-meta --summary sample.dll</tspan></text>
  <line x1="628" y1="72" x2="1164" y2="72" stroke="{GRID}" stroke-width="1.5"/>
  {chr(10).join("  " + r for r in rows).strip()}
</svg>
"""
    (HERE / "banner.svg").write_bytes(svg.encode("utf-8"))


# ---- how it works -----------------------------------------------------------------

def card(x, y, w, title, rows, color, delay, row_h=21):
    h = 36 + row_h * len(rows) + 8
    out = [f'<g class="fade" style="animation-delay: {delay:.2f}s">',
           f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{CARD}" stroke="{color}"/>',
           f'<rect x="{x}" y="{y}" width="{w}" height="28" rx="8" fill="{color}" fill-opacity="0.14"/>',
           text(x + 12, y + 19, title, 12, FG, bold=True)]
    for i, (label, value, vcolor) in enumerate(rows):
        ry = y + 50 + row_h * i
        out.append(text(x + 12, ry, label, 11.5, MUTED))
        out.append(text(x + w - 12, ry, value, 11.5, vcolor, "end"))
    out.append("</g>")
    return "\n  ".join(out), h


def arrow(d, color=MUTED, delay=0.0):
    return (f'<path class="flow" style="animation-delay: {delay:.2f}s" d="{d}" stroke="{color}" stroke-width="2" '
            f'marker-end="url(#arrow)"/>')


def how_it_works(binary):
    summary = run(binary, "--summary")
    il = run(binary, "--il", "Sample.Calculator::Add")
    canonical = run(binary, "--canonical")

    dir_rva, dir_size, dir_sec = grab(r"CLR header\s+: data directory 14, RVA (0x[0-9a-f]+) \((\d+) bytes, in (\S+)\)", summary)
    runtime, = grab(r"runtime version\s+: (\S+)", summary)
    flags, flag_names = grab(r"flags\s+: (0x[0-9a-f]+) \(([^)]*)\)", summary)
    md_rva, md_size = grab(r"metadata\s+: RVA (0x[0-9a-f]+) \((\d+) bytes\)", summary)
    bsjb_at, = grab(r"signature\s+: BSJB at file offset (0x[0-9a-f]+)", summary)
    version, = grab(r"version\s+: (\S+) \(format", summary)
    stream_count, = grab(r"^Streams \((\d+)\)", summary)
    streams = re.findall(r"^  (#\S+)\s+(0x[0-9a-f]+)\s+(\d+)$", summary, re.M)
    table_rows, table_count = grab(r"^  (\d+) rows in (\d+) tables", summary)
    md_rows, md_rowsize = grab(r"^  06  MethodDef\s+(\d+)\s+(\d+)$", summary)
    row, name_off, blob_off, blob_hex, param_row = grab(
        r"MethodDef row (\d+): name #Strings\[(0x[0-9a-f]+)\], signature #Blob\[(0x[0-9a-f]+)\] = ([0-9a-f ]+), params from Param row (\d+)", il)
    mflags, mimpl, mrva, sig_text = grab(rf"^  method {row} (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (.*)$", canonical)
    decl, = grab(r"^\.method (.*)$", il)
    names = re.findall(r"int32 (\w+)[,)]", sig_text)
    blob = blob_hex.split()
    if blob != ["00", "02", "08", "08", "08"] or names != ["a", "b"]:
        sys.exit(f"the diagram explains `00 02 08 08 08` with a, b; got {blob} {names}")
    p1, p2 = int(param_row), int(param_row) + 1

    W, H = 1200, 640
    marker = (f'\n    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
              f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{MUTED}"/></marker>')
    body = []
    body.append(text(40, 48, "HOW CLR-META READS A METHOD · Sample.Calculator::Add in sample.dll", 13, ACCENT,
                     extra=' letter-spacing="2"'))
    body.append(text(40, 76, "Five hops from the PE header to a decoded signature. Every value is from the test fixture;", 13, MUTED))
    body.append(text(40, 96, "the same walk works on any managed PE file, without loading it.", 13, MUTED))

    c1, h1 = card(40, 120, 250, "PE optional header", [
        ("data directory", "14 (CLR)", TEXT),
        ("RVA", dir_rva, BLUE),
        ("size", f"{dir_size} bytes", TEXT),
        ("section", dir_sec, ORANGE),
    ], ORANGE, 0.1)
    c2, h2 = card(350, 120, 300, "CLI header (IMAGE_COR20_HEADER)", [
        ("runtime version", runtime, TEXT),
        ("flags", flags, YELLOW),
        ("", flag_names, YELLOW),
        ("MetaData RVA", md_rva, BLUE),
        ("MetaData size", f"{md_size} bytes", TEXT),
    ], YELLOW, 0.3)
    c3, h3 = card(710, 120, 250, "Metadata root", [
        ("signature", "BSJB", GREEN),
        ("file offset", bsjb_at, BLUE),
        ("version", version, TEXT),
        ("streams", stream_count, TEXT),
    ], GREEN, 0.5)
    c4, h4 = card(40, 330, 250, "Stream headers", [(n, f"{o} · {s}", BLUE if n == "#~" else TEXT) for n, o, s in streams],
                  PURPLE, 0.7)
    c5, h5 = card(350, 330, 300, f"#~ MethodDef row {row} ({md_rowsize} bytes)", [
        ("RVA", mrva, BLUE),
        ("ImplFlags", mimpl, TEXT),
        ("Flags", f"{mflags} public static", YELLOW),
        ("Name", f"#Strings[{name_off}] Add", GREEN),
        ("Signature", f"#Blob[{blob_off}]", PINK),
        ("ParamList", f"Param rows {p1}, {p2}: a, b", GREEN),
    ], ACCENT, 0.9)
    body += [c1, c2, c3, c4, c5]

    # The signature blob, byte by byte.
    bx, by = 710, 330
    meaning = [("00", "DEFAULT", "no this"), ("02", "count", "2 params"), ("08", "I4", "returns int32"),
               ("08", "I4", "a: int32"), ("08", "I4", "b: int32")]
    sig = [f'<g class="fade" style="animation-delay: 1.10s">',
           f'<rect x="{bx}" y="{by}" width="450" height="190" rx="8" fill="{CARD}" stroke="{PINK}"/>',
           f'<rect x="{bx}" y="{by}" width="450" height="28" rx="8" fill="{PINK}" fill-opacity="0.14"/>',
           text(bx + 12, by + 19, f"#Blob[{blob_off}]: method signature", 12, FG, bold=True)]
    for i, (byte, code, what) in enumerate(meaning):
        cx = bx + 20 + i * 84
        sig.append(f'<rect x="{cx}" y="{by + 44}" width="72" height="40" rx="6" fill="{PINK}" fill-opacity="0.16" stroke="{PINK}" stroke-opacity="0.6"/>')
        sig.append(text(cx + 36, by + 70, byte, 16, FG, "middle", bold=True))
        sig.append(text(cx + 36, by + 102, code, 11, PINK, "middle"))
        sig.append(text(cx + 36, by + 119, what, 10.5, MUTED, "middle"))
    sig.append(text(bx + 12, by + 150, "with names from Param, flags from MethodDef:", 11.5, MUTED))
    sig.append(text(bx + 12, by + 173, decl, 13, GREEN, bold=True))
    sig.append("</g>")
    body.append("\n  ".join(sig))

    # Arrows: header → CLI → root → streams → table → blob.
    y1 = 120 + 36 + 21
    body.append(arrow(f"M290 {y1 + 21}H346", ORANGE, 0.2))
    body.append(arrow(f"M650 {y1 + 63}H706", YELLOW, 0.4))
    body.append(arrow(f"M835 {120 + h3}V{120 + h3 + 24}H165V326", GREEN, 0.6))
    body.append(arrow(f"M290 {330 + 50 - 4}H346", PURPLE, 0.8))
    body.append(arrow(f"M650 {330 + 50 + 21 * 4 - 4}H706", PINK, 1.0))

    body.append(text(40, 572, f"The table stream holds {table_rows} rows in {table_count} tables; MethodDef has {md_rows} rows of {md_rowsize} bytes. "
                     "Column widths depend on row counts", 12, MUTED))
    body.append(text(40, 592, "and heap sizes: an index is 2 bytes until its table (or, for a coded index, the largest table it can point to) "
                     "outgrows", 12, MUTED))
    body.append(text(40, 612, "the bits left after the tag. clr-meta sizes every column the way System.Reflection.Metadata does.", 12, MUTED))

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d">
  <title id="t">How clr-meta reads a method</title>
  <desc id="d">From data directory 14 of sample.dll to the CLI header, the BSJB metadata root, the stream headers, MethodDef row {row} in the table stream and its signature blob {blob_hex}.</desc>
  <style>
    text {{ font-family: {FONT}; }}
    .flow {{ fill: none; stroke-dasharray: 2 10; stroke-linecap: round; animation: flow 1.3s linear infinite; }}
    @keyframes flow {{ to {{ stroke-dashoffset: -24; }} }}
    .fade {{ opacity: 0; animation: fade 0.6s ease-out forwards; }}
    @keyframes fade {{ to {{ opacity: 1; }} }}
    @media (prefers-reduced-motion: reduce) {{ .flow {{ animation: none; }} .fade {{ animation: none; opacity: 1; }} }}
  </style>
{frame(W, H, marker)}
  {chr(10).join("  " + b for b in body).strip()}
</svg>
"""
    (HERE / "how-it-works.svg").write_bytes(svg.encode("utf-8"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    banner(sys.argv[1])
    how_it_works(sys.argv[1])
    print("wrote docs/banner.svg and docs/how-it-works.svg")
