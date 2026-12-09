"""Tiny SVG flowchart kit used to draw the Holmes v4 state-flow diagram.

Everything is positioned in one viewBox (units = px at 1:1). The kit only draws
what it is told, then runs a mechanical layout audit:

  * node / label / tag / note / panel-title bounding boxes must not overlap;
  * every node must sit inside exactly one panel;
  * no straight edge segment may run through a box that is not its own end point.

The audit prints warnings and returns a non-zero count so the caller can iterate.
"""
from __future__ import annotations

import html as _html
import math

# --------------------------------------------------------------------------
# text metrics (estimates): CJK / symbols are 1em wide, JetBrains Mono is 0.6em
# --------------------------------------------------------------------------


def _wide(ch: str) -> bool:
    o = ord(ch)
    return (
        0x2E80 <= o <= 0x9FFF
        or 0x3000 <= o <= 0x303F
        or 0xFF00 <= o <= 0xFFEF
        or 0x2460 <= o <= 0x24FF
        or 0x2190 <= o <= 0x21FF
        or 0x2500 <= o <= 0x27BF
        or 0x25A0 <= o <= 0x25FF
        or o in (0x2022, 0x2026, 0x25CF, 0x25CB)
    )


def text_w(s: str, fs: float) -> float:
    return sum(fs * (1.0 if _wide(c) else 0.6) for c in s)


def esc(s: str) -> str:
    return _html.escape(s, quote=True)


def f(v) -> str:
    if isinstance(v, float):
        s = f"{v:.2f}".rstrip("0").rstrip(".")
        return s if s else "0"
    return str(v)


# --------------------------------------------------------------------------
# palette (semantic mapping from the architecture-diagram skill)
# --------------------------------------------------------------------------

LAYERS = {
    "case": ("rgba(8, 51, 68, 0.45)", "#22d3ee"),     # cyan    case / mission
    "scope": ("rgba(76, 29, 149, 0.40)", "#a78bfa"),   # violet  scope / assets / memory
    "cog": ("rgba(76, 29, 149, 0.40)", "#a78bfa"),     # violet  cognition objects
    "intent": ("rgba(6, 78, 59, 0.45)", "#34d399"),    # emerald intents / attempts
    "gate": ("rgba(136, 19, 55, 0.40)", "#fb7185"),    # rose    risk gate / approvals
    "exec": ("rgba(251, 146, 60, 0.20)", "#fb923c"),   # orange  execution / evidence
    "truth": ("rgba(120, 53, 15, 0.30)", "#fbbf24"),   # amber   findings / truth
    "ext": ("rgba(30, 41, 59, 0.50)", "#94a3b8"),      # slate   external / neutral
}

# arrow class -> (colour, dash)
EDGE_CLS = {
    "op": ("#fbbf24", None),        # Operator-only transition
    "agent": ("#34d399", None),     # written by an agent role (Lead/Worker/Strategist/Curator/Verifier)
    "kernel": ("#a78bfa", "7,4"),   # derived by the deterministic kernel fold (0 token)
    "runtime": ("#fb923c", None),   # runtime / watchdog / lease clock
    "block": ("#fb7185", "4,3"),    # deny / fail / reject / prune
    "ref": ("#94a3b8", "2,3"),      # continues in another panel
    "neutral": ("#64748b", None),
}

SIDE_N = {"l": (-1, 0), "r": (1, 0), "t": (0, -1), "b": (0, 1)}

FONT = "'JetBrains Mono', ui-monospace, 'SFMono-Regular', Menlo, monospace"
TITLE_FS = 13.0
SUB_FS = 10.5
LABEL_FS = 10.5
PANEL_HEAD = 46.0


class Node:
    def __init__(self, nid, x, y, w, h, name, sub, kind, layer, fs, sub_fs):
        self.id, self.x, self.y, self.w, self.h = nid, x, y, w, h
        self.name, self.sub, self.kind, self.layer = name, sub or [], kind, layer
        self.fs, self.sub_fs = fs, sub_fs

    @property
    def cx(self):
        return self.x + self.w / 2

    @property
    def cy(self):
        return self.y + self.h / 2

    def port(self, side, t=0.5):
        if side == "l":
            return (self.x, self.y + t * self.h)
        if side == "r":
            return (self.x + self.w, self.y + t * self.h)
        if side == "t":
            return (self.x + t * self.w, self.y)
        return (self.x + t * self.w, self.y + self.h)


def _rounded(pts, r=10.0):
    """Polyline -> path with quadratic rounded corners."""
    if len(pts) == 2:
        return f"M {f(pts[0][0])} {f(pts[0][1])} L {f(pts[1][0])} {f(pts[1][1])}"
    d = f"M {f(pts[0][0])} {f(pts[0][1])}"
    for i in range(1, len(pts) - 1):
        (x0, y0), (x1, y1), (x2, y2) = pts[i - 1], pts[i], pts[i + 1]
        l0 = math.hypot(x1 - x0, y1 - y0)
        l1 = math.hypot(x2 - x1, y2 - y1)
        rr = min(r, l0 / 2, l1 / 2)
        if rr <= 0.5:
            d += f" L {f(x1)} {f(y1)}"
            continue
        ax, ay = x1 - (x1 - x0) / l0 * rr, y1 - (y1 - y0) / l0 * rr
        bx, by = x1 + (x2 - x1) / l1 * rr, y1 + (y2 - y1) / l1 * rr
        d += f" L {f(ax)} {f(ay)} Q {f(x1)} {f(y1)} {f(bx)} {f(by)}"
    d += f" L {f(pts[-1][0])} {f(pts[-1][1])}"
    return d


def _seg_rect(p, q, rect):
    """Liang-Barsky: does segment p-q intersect rect (shrunk by 1px)?"""
    x0, y0, x1, y1 = rect
    x0, y0, x1, y1 = x0 + 1, y0 + 1, x1 - 1, y1 - 1
    dx, dy = q[0] - p[0], q[1] - p[1]
    t0, t1 = 0.0, 1.0
    for pk, qk in ((-dx, p[0] - x0), (dx, x1 - p[0]), (-dy, p[1] - y0), (dy, y1 - p[1])):
        if pk == 0:
            if qk < 0:
                return False
            continue
        t = qk / pk
        if pk < 0:
            if t > t1:
                return False
            t0 = max(t0, t)
        else:
            if t < t0:
                return False
            t1 = min(t1, t)
    return t0 < t1


def _overlap(a, b, pad=0.0):
    return not (
        a[2] + pad <= b[0] or b[2] + pad <= a[0] or a[3] + pad <= b[1] or b[3] + pad <= a[1]
    )


class Flow:
    def __init__(self, width: float, height: float):
        self.w, self.h = width, height
        self.nodes: dict[str, Node] = {}
        self.panels = []        # (no, title, rect, layer, sub)
        self.clusters = []       # (x0, y0, x1, y1)
        self.bg = []            # panel frames, clusters (drawn first)
        self.edges = []         # arrow paths
        self.labels = []        # label backgrounds + text
        self.fg = []            # nodes, dots
        self.top = []           # tags, notes
        self.boxes = []         # dict(kind,id,rect,block)
        self.segs = []          # (edge id, p, q, a_id, b_id)
        self.n_edges = 0

    # ---------------------------------------------------------------- panels
    def panel(self, x, y, w, h, no, title, sub="", layer="case"):
        fill, stroke = LAYERS[layer]
        self.bg.append(
            f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="12" '
            f'fill="rgba(148,163,184,0.025)" stroke="{stroke}" stroke-opacity="0.55" '
            f'stroke-width="1" stroke-dasharray="8,4"/>'
        )
        self.bg.append(
            f'<line x1="{f(x + 1)}" y1="{f(y + PANEL_HEAD)}" x2="{f(x + w - 1)}" y2="{f(y + PANEL_HEAD)}" '
            f'stroke="{stroke}" stroke-opacity="0.25" stroke-width="1"/>'
        )
        tx, ty = x + 16, y + 28
        self.bg.append(
            f'<text x="{f(tx)}" y="{f(ty)}" fill="{stroke}" font-size="14" font-weight="700">{esc(no)}</text>'
        )
        no_w = text_w(no, 14) + 8
        self.bg.append(
            f'<text x="{f(tx + no_w)}" y="{f(ty)}" fill="#ffffff" font-size="14" font-weight="600">{esc(title)}</text>'
        )
        t_w = text_w(title, 14)
        if sub:
            self.bg.append(
                f'<text x="{f(tx + no_w + t_w + 14)}" y="{f(ty)}" fill="#94a3b8" font-size="{f(SUB_FS)}">{esc(sub)}</text>'
            )
            t_w += 14 + text_w(sub, SUB_FS)
        self.boxes.append(
            {
                "kind": "panel-title",
                "id": no,
                "rect": (x + 8, y + 8, x + 16 + no_w + t_w + 6, y + PANEL_HEAD - 6),
                "block": True,
            }
        )
        self.panels.append((no, title, (x, y, x + w, y + h), layer))

    def cluster(self, x, y, w, h, title="", color="#94a3b8", dash="4,4"):
        self.clusters.append((x, y, x + w, y + h))
        self.bg.append(
            f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="8" fill="transparent" '
            f'stroke="{color}" stroke-opacity="0.7" stroke-width="1" stroke-dasharray="{dash}"/>'
        )
        if title:
            self.bg.append(
                f'<text x="{f(x + 10)}" y="{f(y + 13)}" fill="{color}" font-size="10.5">{esc(title)}</text>'
            )
            self.boxes.append(
                {
                    "kind": "cluster-title",
                    "id": "cluster:" + title,
                    "rect": (x + 6, y + 2, x + 12 + text_w(title, 10.5), y + 17),
                    "block": False,
                }
            )

    # ----------------------------------------------------------------- nodes
    def node(
        self,
        nid,
        x,
        y,
        w,
        h,
        name,
        sub=None,
        kind="state",
        layer="intent",
        fs=TITLE_FS,
        sub_fs=SUB_FS,
    ):
        n = Node(nid, x, y, w, h, name, sub, kind, layer, fs, sub_fs)
        self.nodes[nid] = n
        fill, stroke = LAYERS[layer]
        if kind == "start":
            r = min(w, h) / 2
            cx, cy = n.cx, n.cy
            self.fg.append(
                f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{stroke}"/>'
            )
            self.fg.append(
                f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r + 4)}" fill="none" stroke="{stroke}" stroke-width="1.5"/>'
            )
            self.boxes.append({"kind": "node", "id": nid, "rect": (x - 4, y - 4, x + w + 4, y + h + 4), "block": True})
            return n
        if kind == "decision":
            pts = f"{f(n.cx)},{f(y)} {f(x + w)},{f(n.cy)} {f(n.cx)},{f(y + h)} {f(x)},{f(n.cy)}"
            self.fg.append(f'<polygon points="{pts}" fill="#0f172a"/>')
            self.fg.append(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        else:
            self.fg.append(f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="6" fill="#0f172a"/>')
            self.fg.append(
                f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
            )
            if kind == "terminal":
                self.fg.append(
                    f'<rect x="{f(x + 3.5)}" y="{f(y + 3.5)}" width="{f(w - 7)}" height="{f(h - 7)}" rx="4" fill="none" stroke="{stroke}" stroke-width="1"/>'
                )
        # text
        title_lines = name.split("\n")
        sub_lines = list(n.sub)
        lh_t, lh_s = fs * 1.25, sub_fs * 1.35
        total = len(title_lines) * lh_t + (len(sub_lines) * lh_s + 3 if sub_lines else 0)
        top = n.cy - total / 2 + lh_t / 2 + fs * 0.36
        for i, line in enumerate(title_lines):
            self.fg.append(
                f'<text x="{f(n.cx)}" y="{f(top + i * lh_t)}" fill="#ffffff" font-size="{f(fs)}" font-weight="600" text-anchor="middle">{esc(line)}</text>'
            )
            if kind != "decision" and text_w(line, fs) > w - 14:
                print(f"  [text-overflow] node {nid}: title line too wide: {line}")
            if kind == "decision" and text_w(line, fs) > (w - 24) * 0.72:
                print(f"  [text-overflow] node {nid}: decision title too wide: {line}")
        block_top = n.cy - total / 2
        if block_top < y + 6 or block_top + total > y + h - 6:
            print(f"  [text-overflow] node {nid}: text block does not fit vertically (needs {total:.1f}px + padding, has {h})")
        sy = top + len(title_lines) * lh_t + 3 + lh_s / 2 + sub_fs * 0.36
        for i, line in enumerate(sub_lines):
            self.fg.append(
                f'<text x="{f(n.cx)}" y="{f(sy + i * lh_s)}" fill="#aebdd0" font-size="{f(sub_fs)}" text-anchor="middle">{esc(line)}</text>'
            )
            maxw = (w - 14) * (0.58 if kind == "decision" else 1.0)
            if text_w(line, sub_fs) > maxw:
                print(f"  [text-overflow] node {nid}: sub line too wide: {line}")
        self.boxes.append({"kind": "node", "id": nid, "rect": (x, y, x + w, y + h), "block": True})
        return n

    # ----------------------------------------------------------------- edges
    def edge(
        self,
        a,
        b,
        frm=None,
        to=None,
        label="",
        cls="agent",
        via=(),
        ft=0.5,
        tt=0.5,
        lpos=None,
        lanchor=None,
        loff=(0, 0),
        stub=18,
        arrow=True,
        label_fs=LABEL_FS,
        nocheck=False,
        src=None,
    ):
        self.n_edges += 1
        eid = f"e{self.n_edges}"
        color, dash = EDGE_CLS[cls]
        na = None if isinstance(a, tuple) else self.nodes[a]
        nb = None if isinstance(b, tuple) else self.nodes[b]
        auto_frm = auto_to = None
        if na is not None and nb is not None:
            auto_frm, auto_to = self._auto_side(na, nb)
        # start point
        if na is None:
            P0 = a
            n0 = SIDE_N[frm or "r"]
            a_id = src
        else:
            frm = frm or auto_frm
            P0 = na.port(frm, ft)
            n0 = SIDE_N[frm]
            a_id = a
        if nb is None:
            n1 = SIDE_N[to] if to else (-n0[0], -n0[1])
            P1 = (b[0], b[1]) if isinstance(b, tuple) else b
            b_id = None
        else:
            to = to or auto_to
            P1 = nb.port(to, tt)
            n1 = SIDE_N[to]
            b_id = b
        pts = self._route(P0, n0, P1, n1, via, stub)
        d = _rounded(pts)
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        marker = f' marker-end="url(#{eid}-ah)"' if arrow else ""
        self.edges.append(
            f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.5"{dash_attr}{marker}/>'
        )
        if arrow:
            self.edges.append(
                f'<marker id="{eid}-ah" markerWidth="11" markerHeight="9" refX="10" refY="4.5" orient="auto" markerUnits="userSpaceOnUse">'
                f'<path d="M0,0 L11,4.5 L0,9 z" fill="{color}"/></marker>'
            )
        if not nocheck:
            for p, q in zip(pts, pts[1:]):
                self.segs.append((eid, p, q, a_id, b_id, label))
        if label:
            self._edge_label(pts, label, lpos, lanchor, loff, label_fs, color)
        return pts

    @staticmethod
    def _auto_side(na, nb):
        dx, dy = nb.cx - na.cx, nb.cy - na.cy
        if abs(dx) >= abs(dy):
            return ("r", "l") if dx >= 0 else ("l", "r")
        return ("b", "t") if dy >= 0 else ("t", "b")

    @staticmethod
    def _route(P0, n0, P1, n1, via, stub):
        if via:
            return [P0, *via, P1]
        if abs(P0[0] - P1[0]) < 0.5 and abs(P0[1] - P1[1]) < 0.5:
            return [P0, P1]
        if n0[0] == -n1[0] and n0[1] == -n1[1]:  # opposite
            if n0[0] != 0:  # horizontal
                if abs(P0[1] - P1[1]) < 0.5:
                    return [P0, P1]
                mx = (P0[0] + P1[1] * 0 + P1[0]) / 2
                return [P0, (mx, P0[1]), (mx, P1[1]), P1]
            if abs(P0[0] - P1[0]) < 0.5:
                return [P0, P1]
            my = (P0[1] + P1[1]) / 2
            return [P0, (P0[0], my), (P1[0], my), P1]
        if n0[0] * n1[0] + n0[1] * n1[1] == 0:  # perpendicular
            if n0[0] != 0:
                return [P0, (P1[0], P0[1]), P1]
            return [P0, (P0[0], P1[1]), P1]
        # same direction: U-turn around
        if n0[0] != 0:
            ex = max(P0[0], P1[0]) + stub if n0[0] > 0 else min(P0[0], P1[0]) - stub
            return [P0, (ex, P0[1]), (ex, P1[1]), P1]
        ey = max(P0[1], P1[1]) + stub if n0[1] > 0 else min(P0[1], P1[1]) - stub
        return [P0, (P0[0], ey), (P1[0], ey), P1]

    def _edge_label(self, pts, label, lpos, lanchor, loff, fs, color):
        lines = label.split("\n")
        if lpos is None:
            # longest segment midpoint
            best = max(zip(pts, pts[1:]), key=lambda pq: math.dist(pq[0], pq[1]))
            (x0, y0), (x1, y1) = best
            mx, my = (x0 + x1) / 2, (y0 + y1) / 2
            if abs(x1 - x0) >= abs(y1 - y0):  # horizontal segment -> above
                pos, anchor = (mx, my - 7), "middle"
            else:  # vertical -> right
                pos, anchor = (mx + 7, my + fs * 0.36), "start"
        else:
            pos = lpos
            anchor = lanchor or "middle"
        pos = (pos[0] + loff[0], pos[1] + loff[1])
        anchor = lanchor or anchor
        self._label(pos, anchor, lines, fs, color)

    def _label(self, pos, anchor, lines, fs, color):
        x, y = pos
        wmax = max(text_w(l, fs) for l in lines)
        lh = fs * 1.25
        if anchor == "middle":
            x0 = x - wmax / 2
        elif anchor == "end":
            x0 = x - wmax
        else:
            x0 = x
        y0 = y - fs * 0.95
        h = lh * len(lines) + 1
        self.labels.append(
            f'<rect x="{f(x0 - 3)}" y="{f(y0)}" width="{f(wmax + 6)}" height="{f(h)}" rx="3" fill="#0b1220"/>'
        )
        for i, l in enumerate(lines):
            self.labels.append(
                f'<text x="{f(x)}" y="{f(y + i * lh)}" fill="{color}" font-size="{f(fs)}" text-anchor="{anchor}">{esc(l)}</text>'
            )
        self.boxes.append(
            {"kind": "label", "id": "|".join(lines), "rect": (x0 - 3, y0, x0 + wmax + 3, y0 + h), "block": False}
        )

    def loop(self, nid, side="t", label="", cls="agent", extent=30, span=0.34, ft=0.5, label_pos=None):
        n = self.nodes[nid]
        self.n_edges += 1
        eid = f"e{self.n_edges}"
        color, dash = EDGE_CLS[cls]
        if side in ("t", "b"):
            y = n.y if side == "t" else n.y + n.h
            x0, x1 = n.x + n.w * (ft - span / 2), n.x + n.w * (ft + span / 2)
            ey = y - extent if side == "t" else y + extent
            pts = [(x0, y), (x0, ey), (x1, ey), (x1, y)]
        else:
            x = n.x if side == "l" else n.x + n.w
            y0, y1 = n.y + n.h * (ft - span / 2), n.y + n.h * (ft + span / 2)
            ex = x - extent if side == "l" else x + extent
            pts = [(x, y0), (ex, y0), (ex, y1), (x, y1)]
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        self.edges.append(
            f'<path d="{_rounded(pts, 12)}" fill="none" stroke="{color}" stroke-width="1.5"{dash_attr} marker-end="url(#{eid}-ah)"/>'
        )
        self.edges.append(
            f'<marker id="{eid}-ah" markerWidth="11" markerHeight="9" refX="10" refY="4.5" orient="auto" markerUnits="userSpaceOnUse">'
            f'<path d="M0,0 L11,4.5 L0,9 z" fill="{color}"/></marker>'
        )
        for p, q in zip(pts, pts[1:]):
            self.segs.append((eid, p, q, nid, nid, label))
        if label:
            if label_pos is None:
                if side == "t":
                    label_pos, anchor = ((pts[1][0] + pts[2][0]) / 2, ey - 6), "middle"
                elif side == "b":
                    label_pos, anchor = ((pts[1][0] + pts[2][0]) / 2, ey + LABEL_FS + 4), "middle"
                elif side == "l":
                    label_pos, anchor = (ex - 6, ey_mid(pts) - 6), "middle"
                else:
                    label_pos, anchor = (ex + 6, ey_mid(pts) - 6), "middle"
            else:
                anchor = "middle"
            self._label(label_pos, anchor, label.split("\n"), LABEL_FS, color)

    # ------------------------------------------------------------ tags/notes
    def tag(self, ref, corner="tr", text="→⑨", dx=0, dy=0, color=None, fs=10.0):
        if isinstance(ref, Node):
            n = ref
        else:
            n = self.nodes[ref]
        cx = {"l": n.x, "r": n.x + n.w, "t": n.cx, "b": n.cx, "tl": n.x, "tr": n.x + n.w, "bl": n.x, "br": n.x + n.w}[corner]
        cy = {"l": n.cy, "r": n.cy, "t": n.y, "b": n.y + n.h, "tl": n.y, "tr": n.y, "bl": n.y + n.h, "br": n.y + n.h}[corner]
        w = text_w(text, fs) + 10
        h = fs + 7
        x0 = cx - w / 2 + dx
        y0 = cy - h / 2 + dy
        color = color or "#94a3b8"
        self.top.append(
            f'<rect x="{f(x0)}" y="{f(y0)}" width="{f(w)}" height="{f(h)}" rx="{f(h / 2)}" fill="#0f172a" stroke="{color}" stroke-width="1"/>'
        )
        self.top.append(
            f'<text x="{f(x0 + w / 2)}" y="{f(y0 + h / 2 + fs * 0.36)}" fill="{color}" font-size="{f(fs)}" text-anchor="middle">{esc(text)}</text>'
        )
        self.boxes.append({"kind": "tag", "id": text, "rect": (x0, y0, x0 + w, y0 + h), "block": False})

    def note(self, x, y, lines, color="#94a3b8", fs=SUB_FS, title=None, bar=None, lh_mult=1.42):
        yy = y + fs
        if title:
            self.top.append(
                f'<text x="{f(x)}" y="{f(yy)}" fill="{bar or color}" font-size="{f(fs)}" font-weight="600">{esc(title)}</text>'
            )
            yy += fs * lh_mult
        wmax = 0
        for i, l in enumerate(lines):
            self.top.append(f'<text x="{f(x)}" y="{f(yy + i * fs * lh_mult)}" fill="{color}" font-size="{f(fs)}">{esc(l)}</text>')
            wmax = max(wmax, text_w(l, fs))
        if title:
            wmax = max(wmax, text_w(title, fs))
        n = len(lines) + (1 if title else 0)
        h = n * fs * lh_mult
        if bar:
            self.top.append(
                f'<line x1="{f(x - 8)}" y1="{f(y + 2)}" x2="{f(x - 8)}" y2="{f(y + h - 2)}" stroke="{bar}" stroke-width="2.5"/>'
            )
        self.boxes.append({"kind": "note", "id": (title or "") + "|" + lines[0][:18], "rect": (x - 9, y + 1, x + wmax + 2, y + h), "block": False})

    def text(self, x, y, s, color="#94a3b8", fs=SUB_FS, anchor="start", weight=None):
        """Free floating text that participates in the overlap audit."""
        w = text_w(s, fs)
        x0 = x - w / 2 if anchor == "middle" else (x - w if anchor == "end" else x)
        wt = f' font-weight="{weight}"' if weight else ""
        self.top.append(f'<text x="{f(x)}" y="{f(y)}" fill="{color}" font-size="{f(fs)}"{wt} text-anchor="{anchor}">{esc(s)}</text>')
        self.boxes.append({"kind": "text", "id": s[:24], "rect": (x0, y - fs * 0.95, x0 + w, y + fs * 0.3), "block": False})

    # ------------------------------------------------------------------ audit
    def audit(self):
        problems = 0
        # 1. box-box overlaps (ignore panel-title vs its own cluster etc.)
        blockers = [b for b in self.boxes if b["kind"] in ("node", "panel-title", "start")]
        softs = [b for b in self.boxes if b["kind"] not in ("node",)]
        for i, a in enumerate(self.boxes):
            for b in self.boxes[i + 1:]:
                if a["kind"] == "panel-title" and b["kind"] == "panel-title":
                    continue
                if _overlap(a["rect"], b["rect"], pad=1.5):
                    print(f"  [overlap] {a['kind']} '{a['id']}'  x  {b['kind']} '{b['id']}'")
                    problems += 1
        # 2. every node inside exactly one panel
        for n in self.nodes.values():
            inside = [p for p in self.panels if p[2][0] <= n.x and p[2][1] <= n.y and n.x + n.w <= p[2][2] and n.y + n.h <= p[2][3]]
            if len(inside) != 1:
                print(f"  [panel] node {n.id} is inside {len(inside)} panels")
                problems += 1
        # 3. edges through foreign boxes
        for eid, p, q, a_id, b_id, lab in self.segs:
            for bx in self.boxes:
                if not bx["block"]:
                    continue
                if bx["kind"] == "node" and bx["id"] in (a_id, b_id):
                    continue
                if _seg_rect(p, q, bx["rect"]):
                    print(f"  [edge-through] {eid} ({lab or 'nolabel'}) passes through {bx['kind']} '{bx['id']}'")
                    problems += 1
        # 4. inside canvas
        for b in self.boxes:
            r = b["rect"]
            if r[0] < 0 or r[1] < 0 or r[2] > self.w or r[3] > self.h:
                print(f"  [canvas] {b['kind']} '{b['id']}' outside canvas")
                problems += 1
        # 5. notes and free text must stay inside their panel with a visible margin
        for b in self.boxes:
            if b["kind"] not in ("note", "text"):
                continue
            r = b["rect"]
            home = [p for p in self.panels if p[2][0] <= r[0] and p[2][1] <= r[1] and r[1] < p[2][3]]
            if not home:
                print(f"  [note-out] {b['kind']} '{b['id']}' starts outside every panel")
                problems += 1
                continue
            pr = home[0][2]
            if r[2] > pr[2] - 12:
                print(f"  [note-wide] {b['kind']} '{b['id']}' right edge {r[2]:.0f} vs panel right {pr[2]:.0f}")
                problems += 1
            if r[3] > pr[3] - 6:
                print(f"  [note-low] {b['kind']} '{b['id']}' bottom {r[3]:.0f} vs panel bottom {pr[3]:.0f}")
                problems += 1
        # 6. nothing straddles a cluster border: whatever starts inside a cluster must end inside it
        for b in self.boxes:
            if b["kind"] in ("panel-title", "cluster-title"):
                continue
            r = b["rect"]
            for c in self.clusters:
                if c[0] <= r[0] < c[2] and c[1] <= r[1] < c[3]:
                    if r[2] > c[2] - 4 or r[3] > c[3] - 4:
                        print(
                            f"  [cluster-straddle] {b['kind']} '{b['id']}' ends {r[2]:.0f},{r[3]:.0f} "
                            f"vs cluster {c[2]:.0f},{c[3]:.0f} (starts {c[0]:.0f},{c[1]:.0f})"
                        )
                        problems += 1
                    break
        return problems

    # ----------------------------------------------------------------- render
    def render(self):
        defs = (
            '<defs><pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">'
            '<path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" stroke-width="0.5"/></pattern></defs>'
        )
        body = (
            f'<rect width="100%" height="100%" fill="url(#grid)"/>'
            + "\n".join(self.bg)
            + "\n".join(self.edges)
            + "\n".join(self.labels)
            + "\n".join(self.fg)
            + "\n".join(self.top)
        )
        return (
            f'<svg viewBox="0 0 {f(self.w)} {f(self.h)}" width="{f(self.w)}" height="{f(self.h)}" '
            f'xmlns="http://www.w3.org/2000/svg" font-family="{FONT}">{defs}{body}</svg>'
        )


def ey_mid(pts):
    return (pts[1][1] + pts[2][1]) / 2
