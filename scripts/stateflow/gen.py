#!/usr/bin/env python3
"""Build the Holmes v4 end-to-end state-flow diagram (one HTML file, inline SVG).

Content is pinned to the code at git 773e8fc.

usage: gen.py [out.html] [panel-id ...]      (panel ids limit drawing while iterating)
"""
import importlib
import sys

from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowlib  # noqa: E402
import page  # noqa: E402
from flowlib import Flow  # noqa: E402

W = 1400
OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].isdigit() else str(Path(__file__).resolve().parents[2] / "docs/holmes-v4-state-flow.html")
ONLY = [a for a in sys.argv[1:] if a.isdigit()]

PANELS = [
    ("0", "pa", "p_overview"),
    ("1", "pa", "p_case"),
    ("2", "pa", "p_mission"),
    ("3", "pa", "p_scope"),
    ("4", "pa", "p_cog"),
    ("5", "pb", "p_intent"),
    ("6", "pb", "p_attempt"),
    ("7", "pb", "p_gate"),
    ("8", "pb", "p_evidence"),
    ("9", "pb", "p_settle"),
    ("10", "pc", "p_finding"),
    ("11", "pc", "p_verify"),
    ("12", "pc", "p_guard"),
    ("13", "pc", "p_memory"),
]

CSS = """
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'JetBrains Mono', ui-monospace, 'SFMono-Regular', Menlo, monospace; background: #020617; min-height: 100vh; padding: 2rem; color: white; }
  .container { max-width: 1760px; margin: 0 auto; }
  .header { margin-bottom: 1.5rem; }
  .header-row { display: flex; align-items: center; gap: 1rem; margin-bottom: 0.5rem; }
  .pulse-dot { width: 12px; height: 12px; background: #22d3ee; border-radius: 50%; animation: pulse 2s infinite; }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
  h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.025em; }
  .subtitle { color: #94a3b8; font-size: 0.875rem; margin-left: 1.75rem; }
  .diagram-container { background: rgba(15, 23, 42, 0.5); border-radius: 1rem; border: 1px solid #1e293b; padding: 1.5rem; overflow: auto; }
  svg { display: block; width: 100%; min-width: __W__px; max-width: 1900px; height: auto; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1rem; margin-top: 2rem; }
  .card { background: rgba(15, 23, 42, 0.5); border-radius: 0.75rem; border: 1px solid #1e293b; padding: 1.25rem; }
  .card-header { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.75rem; }
  .card-dot { width: 8px; height: 8px; border-radius: 50%; }
  .card-dot.cyan { background: #22d3ee; } .card-dot.emerald { background: #34d399; } .card-dot.violet { background: #a78bfa; }
  .card-dot.amber { background: #fbbf24; } .card-dot.rose { background: #fb7185; }
  .card h3 { font-size: 0.875rem; font-weight: 600; }
  .card ul { list-style: none; color: #94a3b8; font-size: 0.75rem; }
  .card li { margin-bottom: 0.375rem; line-height: 1.5; padding-left: 1.4em; text-indent: -1.4em; }
  .card li .no { display: inline-block; width: 1.4em; text-indent: 0; color: #fb7185; font-weight: 600; }
  .card code { color: #e2e8f0; background: rgba(148,163,184,0.14); padding: 0 4px; border-radius: 4px; font-size: 0.92em; }
  .card .tag { color: #34d399; }
  .card.wide { grid-column: 1 / -1; }
  .card.wide ul { columns: 2; column-gap: 2.5rem; }
  .card.wide li { break-inside: avoid; }
  @media (max-width: 1000px) { .card.wide ul { columns: 1; } }
  .footer { text-align: center; margin-top: 1.5rem; color: #475569; font-size: 0.75rem; }
"""

CARDS = "__CARDS__"


def card(dot, title, items):
    lis = "\n".join(f"      <li>• {i}</li>" for i in items)
    return f"""    <div class="card">
      <div class="card-header"><div class="card-dot {dot}"></div><h3>{title}</h3></div>
      <ul>
{lis}
      </ul>
    </div>"""


def build():
    mods = {name: importlib.import_module(name) for name in ("pa", "pb", "pc") if name in sys.modules or _try(name)}
    fl = Flow(W, 100000)
    y = 20
    for no, mod, fn in PANELS:
        m = mods.get(mod)
        if m is None:
            continue
        m.ONLY = set(ONLY)
        y = getattr(m, fn)(fl, y)
    fl.h = y
    problems = fl.audit()
    svg = fl.render()
    html = f"""<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Holmes v4 端到端状态流转</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>{CSS.replace("__W__", str(W))}</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="header-row"><div class="pulse-dot"></div><h1>Holmes v4 端到端状态流转</h1></div>
    <p class="subtitle">__SUBTITLE__</p>
  </div>
  <div class="diagram-container">
{svg}
  </div>
  <div class="cards">
{CARDS}
  </div>
  <p class="footer">__FOOTER__</p>
</div>
</body>
</html>
"""
    html = html.replace("__SUBTITLE__", page.SUBTITLE).replace("__CARDS__", page.CARDS_HTML).replace("__FOOTER__", page.FOOTER)
    open(OUT, "w").write(html)
    print(f"wrote {OUT}: canvas {W}x{fl.h:.0f}, nodes {len(fl.nodes)}, edges {fl.n_edges}, audit problems {problems}")
    if "-v" in sys.argv:
        print("panels:", " ".join(f"{no}@{int(r[1])}-{int(r[3])}" for no, _t, r, _l in fl.panels))
    return problems


def _try(name):
    try:
        importlib.import_module(name)
        return True
    except ModuleNotFoundError as e:
        if e.name == name:
            return False
        raise


if __name__ == "__main__":
    sys.exit(1 if build() else 0)
