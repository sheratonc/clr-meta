#!/usr/bin/env python3
"""Records a terminal session on the test fixture and renders it as an
animated terminal SVG: commands are typed out, output appears line by
line, and the final frame stays on screen.

    python3 docs/make_demo.py record target/release/clr-meta   # writes docs/demo-transcript.txt
    python3 docs/make_demo.py > docs/demo.svg                  # renders the transcript

Recording runs each command in tests/fixtures, with `--color always` added
to clr-meta so the transcript keeps the tool's own ANSI colors; the
rendering maps those escape codes to the palette below. The transcript is
real output: nothing is edited by hand.
"""

import re
import shlex
import subprocess
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRANSCRIPT = HERE / "demo-transcript.txt"
FIXTURES = HERE.parent / "tests" / "fixtures"

COMMANDS = [
    "file sample.dll",
    "clr-meta -t Sample.Collections.Algorithms sample.dll",
    "clr-meta --il Sample.Calculator::Add sample.dll",
]

FONT = ("ui-monospace, 'JetBrains Mono', 'Cascadia Code', SFMono-Regular, "
        "Consolas, 'Liberation Mono', Menlo, monospace")
SIZE = 13.2
CW = 7.95          # advance per character; every line is pinned to this grid
LH = 19.5
PAD_X, PAD_TOP, PAD_BOTTOM, BAR = 22, 18, 20, 36

BG, BAR_BG, BORDER = "#0d1117", "#161b22", "#30363d"
FG, MUTED, DIM = "#e6edf3", "#8b949e", "#6e7681"
SGR = {"31": "#ff7b72", "32": "#7ee787", "33": "#e3b341", "34": "#79c0ff",
       "35": "#d2a8ff", "36": "#56d4dd"}
PROMPT = "#7ee787"


def record(binary: str) -> None:
    lines = []
    for cmd in COMMANDS:
        argv = shlex.split(cmd)
        if argv[0] == "clr-meta":
            argv = [binary, "--color", "always"] + argv[1:]
        out = subprocess.run(argv, cwd=FIXTURES, capture_output=True, check=True).stdout
        lines.append(f"$ {cmd}")
        lines.extend(out.decode("utf-8").rstrip("\n").split("\n"))
    TRANSCRIPT.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    print(f"wrote {TRANSCRIPT} ({len(lines)} lines)")


ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def segments(line: str) -> list[tuple[str, str, bool]]:
    """Splits a line into (text, color, bold) runs, following its SGR codes."""
    if line.startswith("$ "):
        return [("$ ", PROMPT, True), (line[2:], FG, True)]
    runs, color, bold, pos = [], FG, False, 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            runs.append((line[pos:m.start()], color, bold))
        for code in (m.group(1) or "0").split(";"):
            if code == "0":
                color, bold = FG, False
            elif code == "1":
                bold = True
            elif code == "2":
                color = DIM
            elif code in SGR:
                color = SGR[code]
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], color, bold))
    return runs


def visible(line: str) -> str:
    return ANSI.sub("", line)


def text_element(line: str, y: float, extra: str = "") -> str:
    bold_attr = ' font-weight="700"'
    spans = "".join(
        f'<tspan fill="{color}"{bold_attr if bold else ""}>{escape(text)}</tspan>'
        for text, color, bold in segments(line)
    )
    n = len(visible(line))
    length = f' textLength="{n * CW:.1f}" lengthAdjust="spacing"' if n else ""
    return f'<text x="{PAD_X}" y="{y:.1f}"{length}{extra} xml:space="preserve">{spans}</text>'


def render() -> None:
    lines = TRANSCRIPT.read_text(encoding="utf-8").splitlines()
    cols = max(len(visible(l)) for l in lines)
    width = PAD_X * 2 + cols * CW
    rows = len(lines) + 1  # plus the final prompt
    height = BAR + PAD_TOP + rows * LH + PAD_BOTTOM

    css = [
        f"text {{ font-family: {FONT}; font-size: {SIZE}px; }}",
        ".l { opacity: 0; animation: show 0.01s steps(1, end) forwards; }",
        "@keyframes show { to { opacity: 1; } }",
        "@keyframes hide { to { opacity: 0; } }",
        ".cursor { animation: blink 1.06s step-end infinite; }",
        "@keyframes blink { 50% { opacity: 0; } }",
    ]
    body = []
    t = 0.6
    for i, line in enumerate(lines):
        y = BAR + PAD_TOP + (i + 1) * LH - 5
        top = y - LH + 5
        if line.startswith("$ "):
            n = len(line) - 2
            typing = min(1.8, max(0.4, n * 0.03))
            css.append(f"@keyframes type{i} {{ to {{ transform: translateX({n * CW:.1f}px); }} }}")
            css.append(f".ty{i} {{ animation: type{i} {typing:.2f}s steps({n}, end) {t:.2f}s both; }}")
            css.append(f".cu{i} {{ animation: hide 0.01s steps(1, end) {t + typing:.2f}s forwards; }}")
            x0 = PAD_X + 2 * CW
            body.append(
                f'<g class="l" style="animation-delay: {t:.2f}s">'
                f"{text_element(line, y)}"
                f'<g class="ty{i}"><rect class="cover" x="{x0:.1f}" y="{top:.1f}" width="{width - x0:.1f}" height="{LH}" fill="{BG}"/>'
                f'<rect class="cu{i} cover" x="{x0:.1f}" y="{top + 3:.1f}" width="{CW:.1f}" height="{LH - 5}" fill="{FG}" opacity="0.85"/></g>'
                f"</g>"
            )
            t += typing + 0.45
        else:
            body.append(text_element(line, y, f' class="l" style="animation-delay: {t:.2f}s"'))
            t += 0.05 if visible(line) else 0.02
            if i + 1 < len(lines) and lines[i + 1].startswith("$ "):
                t += 0.9

    y = BAR + PAD_TOP + rows * LH - 5
    body.append(
        f'<g class="l" style="animation-delay: {t:.2f}s">'
        f'<text x="{PAD_X}" y="{y:.1f}"><tspan fill="{PROMPT}" font-weight="700">$</tspan></text>'
        f'<rect class="cursor" x="{PAD_X + 2 * CW:.1f}" y="{y - LH + 8:.1f}" width="{CW:.1f}" height="{LH - 5}" fill="{FG}" opacity="0.85"/>'
        f"</g>"
    )
    css.append("@media (prefers-reduced-motion: reduce) { .l { animation: none; opacity: 1; } .cover { display: none; } g[class^=\"ty\"], .cursor { animation: none; } }")

    dots = "".join(
        f'<circle cx="{20 + k * 18}" cy="{BAR / 2}" r="5.5" fill="{c}"/>'
        for k, c in enumerate(["#ff5f57", "#febc2e", "#28c840"])
    )
    title = (f'<text x="{width / 2:.1f}" y="{BAR / 2 + 4.5}" text-anchor="middle" fill="{MUTED}" '
             f'font-size="12">clr-meta: types, signatures and IL from a .NET assembly</text>')
    label = ("Terminal demo: file identifies a .NET assembly; clr-meta lists a generic type's "
             "methods with decoded signatures and disassembles a method's IL")
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" viewBox="0 0 {width:.1f} {height:.1f}" role="img" aria-label="{label}">
  <style>
    {chr(10).join("    " + c for c in css).strip()}
  </style>
  <rect x="0.75" y="0.75" width="{width - 1.5:.1f}" height="{height - 1.5:.1f}" rx="12" fill="{BG}" stroke="{BORDER}" stroke-width="1.5"/>
  <path d="M0.75 {BAR}V12.75a12 12 0 0 1 12-12h{width - 25.5:.1f}a12 12 0 0 1 12 12V{BAR}z" fill="{BAR_BG}"/>
  <line x1="0.75" y1="{BAR}" x2="{width - 0.75:.1f}" y2="{BAR}" stroke="{BORDER}"/>
  {dots}
  {title}
  {chr(10).join("  " + b for b in body).strip()}
</svg>
"""
    sys.stdout.buffer.write(svg.encode("utf-8"))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "record":
        record(sys.argv[2])
    else:
        render()
