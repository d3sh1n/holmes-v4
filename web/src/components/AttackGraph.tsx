import { useEffect, useMemo, useRef, useState } from "react";
import { t, type Lang } from "../i18n";
import type { AttackGraphView } from "../types";

const LAYER_ORDER: Record<string, number> = {
  goal: 0,
  target: 1,
  product_model: 2,
  invariant: 3,
  hypothesis: 4,
  primitive: 4,
  gap: 5,
  intent: 6,
  approval: 6,
  finding: 7,
};

const NODE_COLOR: Record<string, string> = {
  goal: "#14b8a6",
  target: "#38bdf8",
  product_model: "#818cf8",
  invariant: "#a78bfa",
  hypothesis: "#f59e0b",
  primitive: "#22c55e",
  gap: "#fb7185",
  intent: "#06b6d4",
  approval: "#f97316",
  finding: "#ef4444",
};

const ALL_KINDS = Object.keys(NODE_COLOR);

export function AttackGraph({ graph, lang }: { graph: AttackGraphView; lang: Lang }) {
  const [zoom, setZoom] = useState(0.9);
  const [dragging, setDragging] = useState(false);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const dragOrigin = useRef({ mx: 0, my: 0, sl: 0, st: 0 });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hiddenKinds, setHiddenKinds] = useState<Record<string, boolean>>({});

  // Register non-passive wheel listener so Ctrl/Cmd + wheel zooms ONLY the graph, not the browser tab (#25.18).
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (e.ctrlKey || e.metaKey) {
        e.preventDefault();
        const delta = e.deltaY < 0 ? 0.1 : -0.1;
        setZoom((z) => Math.min(1.9, Math.max(0.55, Number((z + delta).toFixed(2)))));
      }
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [graph.nodes.length]);

  const visibleNodes = useMemo(
    () => graph.nodes.filter((n) => !hiddenKinds[n.kind]),
    [graph.nodes, hiddenKinds]
  );

  const visibleIdSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () => graph.edges.filter((e) => visibleIdSet.has(e.from) && visibleIdSet.has(e.to)),
    [graph.edges, visibleIdSet]
  );

  // Compute connected causal neighborhood (all upstream + downstream nodes) when a node is selected.
  const highlightedIds = useMemo(() => {
    if (!selectedId || !visibleIdSet.has(selectedId)) return null;
    const set = new Set<string>([selectedId]);
    const upQueue = [selectedId];
    while (upQueue.length > 0) {
      const cur = upQueue.shift()!;
      for (const e of visibleEdges) {
        if (e.to === cur && !set.has(e.from)) {
          set.add(e.from);
          upQueue.push(e.from);
        }
      }
    }
    const downQueue = [selectedId];
    while (downQueue.length > 0) {
      const cur = downQueue.shift()!;
      for (const e of visibleEdges) {
        if (e.from === cur && !set.has(e.to)) {
          set.add(e.to);
          downQueue.push(e.to);
        }
      }
    }
    return set;
  }, [selectedId, visibleEdges, visibleIdSet]);

  if (!graph.nodes.length) {
    return <div className="empty">{t(lang, "graphEmpty")}</div>;
  }

  // Group into occupied columns only so empty layers never waste horizontal space.
  const rawLayers = new Map<number, typeof visibleNodes>();
  for (const n of visibleNodes) {
    const col = LAYER_ORDER[n.kind] ?? 3;
    const list = rawLayers.get(col) || [];
    list.push(n);
    rawLayers.set(col, list);
  }
  const sortedCols = Array.from(rawLayers.keys()).sort((a, b) => a - b);

  const colWidth = 212;
  const rowHeight = 72;
  const numCols = Math.max(sortedCols.length, 1);
  const maxRows = Math.max(...Array.from(rawLayers.values()).map((v) => v.length), 1);
  const width = Math.max(580, numCols * colWidth + 60);
  const height = Math.max(260, maxRows * rowHeight + 70);

  const pos = new Map<string, { x: number; y: number }>();
  sortedCols.forEach((origCol, packedIdx) => {
    const items = rawLayers.get(origCol) || [];
    const x = 118 + packedIdx * colWidth;
    const yOffset = ((maxRows - items.length) * rowHeight) / 2;
    items.forEach((node, i) => {
      pos.set(node.id, { x, y: 48 + yOffset + i * rowHeight });
    });
  });

  const presentKinds = ALL_KINDS.filter((k) => graph.nodes.some((n) => n.kind === k));
  const selectedNode = selectedId ? visibleNodes.find((n) => n.id === selectedId) || null : null;
  const incomingEdges = selectedNode ? visibleEdges.filter((e) => e.to === selectedNode.id) : [];
  const outgoingEdges = selectedNode ? visibleEdges.filter((e) => e.from === selectedNode.id) : [];
  const nodeMap = new Map(visibleNodes.map((n) => [n.id, n]));

  const renderedW = Math.round(width * zoom);
  const renderedH = Math.round(height * zoom);

  return (
    <div>
      <div className="graph-toolbar">
        <div className="row" style={{ gap: 6 }}>
          {presentKinds.map((kind) => {
            const active = !hiddenKinds[kind];
            const color = NODE_COLOR[kind];
            return (
              <button
                key={kind}
                type="button"
                className={`filter-chip ${active ? "active" : ""}`}
                style={{
                  borderColor: active ? color : undefined,
                  color: active ? color : undefined,
                }}
                onClick={() =>
                  setHiddenKinds((prev) => ({
                    ...prev,
                    [kind]: !prev[kind],
                  }))
                }
              >
                <span className="dot" style={{ background: color }} />
                {kind}
              </button>
            );
          })}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            {t(lang, "graphClickHint")}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
          >
            −
          </button>
          <span className="badge b-muted mono">{Math.round(zoom * 100)}%</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setZoom((z) => Math.min(1.9, Number((z + 0.15).toFixed(2))))}
          >
            +
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const stageW = stageRef.current?.clientWidth || 640;
              const fit = Math.max(0.62, Math.min(1, Number(((stageW - 16) / width).toFixed(2))));
              setZoom(fit);
              if (stageRef.current) {
                stageRef.current.scrollLeft = 0;
                stageRef.current.scrollTop = 0;
              }
              setSelectedId(null);
            }}
          >
            {t(lang, "graphFit")}
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setZoom(1)}>
            100%
          </button>
        </div>
      </div>

      <div className={`graph-layout ${selectedNode ? "with-inspector" : ""}`}>
        <div
          ref={stageRef}
          className="graph-stage"
          style={{ cursor: dragging ? "grabbing" : "grab" }}
          onMouseDown={(e) => {
            if ((e.target as HTMLElement).closest("[data-graph-node]")) return;
            const el = stageRef.current;
            if (!el) return;
            setDragging(true);
            dragOrigin.current = {
              mx: e.clientX,
              my: e.clientY,
              sl: el.scrollLeft,
              st: el.scrollTop,
            };
          }}
          onMouseMove={(e) => {
            if (!dragging || !stageRef.current) return;
            stageRef.current.scrollLeft = dragOrigin.current.sl - (e.clientX - dragOrigin.current.mx);
            stageRef.current.scrollTop = dragOrigin.current.st - (e.clientY - dragOrigin.current.my);
          }}
          onMouseUp={() => setDragging(false)}
          onMouseLeave={() => setDragging(false)}
        >
          <svg
            width={renderedW}
            height={renderedH}
            viewBox={`0 0 ${width} ${height}`}
            style={{ display: "block", userSelect: "none" }}
            onClick={(e) => {
              if (!(e.target as HTMLElement).closest("[data-graph-node]")) {
                setSelectedId(null);
              }
            }}
          >
            <defs>
              <pattern id="tac-grid" width="28" height="28" patternUnits="userSpaceOnUse">
                <path
                  d="M 28 0 L 0 0 0 28"
                  fill="none"
                  stroke="rgba(56,189,248,0.06)"
                  strokeWidth="1"
                />
              </pattern>
              <marker id="holmes-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                <path d="M0,0 L7,3 L0,6 Z" fill="#5d7291" />
              </marker>
              <marker id="holmes-arrow-hi" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                <path d="M0,0 L7,3 L0,6 Z" fill="#38bdf8" />
              </marker>
            </defs>

            <rect width={width} height={height} fill="url(#tac-grid)" />

            <g>
              {visibleEdges.map((e, idx) => {
                const p1 = pos.get(e.from);
                const p2 = pos.get(e.to);
                if (!p1 || !p2) return null;
                const x1 = p1.x + 88;
                const y1 = p1.y;
                const x2 = p2.x - 88;
                const y2 = p2.y;
                const dx = Math.max(36, Math.abs(x2 - x1) * 0.45);
                const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
                const isLit = !highlightedIds || (highlightedIds.has(e.from) && highlightedIds.has(e.to));
                const mx = (x1 + x2) / 2;
                const my = (y1 + y2) / 2;
                return (
                  <g key={idx} opacity={isLit ? 1 : 0.16}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={highlightedIds && isLit ? "#38bdf8" : "#334a6b"}
                      strokeWidth={highlightedIds && isLit ? 2.2 : 1.5}
                      markerEnd={highlightedIds && isLit ? "url(#holmes-arrow-hi)" : "url(#holmes-arrow)"}
                    />
                    <text
                      x={mx}
                      y={my - 6}
                      fill={highlightedIds && isLit ? "#7dd3fc" : "#64748b"}
                      fontSize="10"
                      textAnchor="middle"
                    >
                      <title>{e.relation}</title>
                      {e.relation.length > 22 ? `${e.relation.slice(0, 21)}…` : e.relation}
                    </text>
                  </g>
                );
              })}

              {visibleNodes.map((n) => {
                const p = pos.get(n.id);
                if (!p) return null;
                const color = NODE_COLOR[n.kind] || "#8ea1bd";
                const label = n.label.length > 23 ? `${n.label.slice(0, 22)}…` : n.label;
                const isSelected = selectedId === n.id;
                const isLit = !highlightedIds || highlightedIds.has(n.id);
                return (
                  <g
                    key={n.id}
                    data-graph-node="true"
                    transform={`translate(${p.x - 88}, ${p.y - 24})`}
                    opacity={isLit ? 1 : 0.22}
                    style={{ cursor: "pointer" }}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSelectedId((prev) => (prev === n.id ? null : n.id));
                    }}
                  >
                    <rect
                      width={176}
                      height={48}
                      rx={8}
                      fill={isSelected ? "#16243a" : "#0e1522"}
                      stroke={isSelected ? "#38bdf8" : color}
                      strokeWidth={isSelected ? 2.4 : 1.5}
                    />
                    <rect width={4} height={48} rx={2} fill={color} />
                    <text x={12} y={17} fill={color} fontSize="9.5" fontWeight="700">
                      {n.kind.toUpperCase()} · {n.status}
                    </text>
                    <text x={12} y={35} fill="#e6edf7" fontSize="11.5">
                      {label}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {selectedNode && (
          <div className="graph-inspector">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
              <strong>{t(lang, "graphInspector")}</strong>
              <button
                type="button"
                className="btn-ghost-xs"
                onClick={() => setSelectedId(null)}
              >
                ✕
              </button>
            </div>
            <div style={{ marginBottom: 10 }}>
              <span
                className="badge"
                style={{
                  color: NODE_COLOR[selectedNode.kind],
                  borderColor: NODE_COLOR[selectedNode.kind],
                  background: "rgba(56,189,248,0.08)",
                }}
              >
                {selectedNode.kind}
              </span>{" "}
              <span className="badge b-muted">{selectedNode.status}</span>
            </div>
            <div style={{ fontWeight: 600, marginBottom: 6, wordBreak: "break-word" }}>
              {selectedNode.label}
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 12 }}>
              ID: {selectedNode.id}
            </div>

            <div className="stat-label" style={{ marginBottom: 6 }}>
              {t(lang, "graphUpstream")} ({incomingEdges.length})
            </div>
            {incomingEdges.length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>—</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5, marginBottom: 12 }}>
                {incomingEdges.map((e, i) => {
                  const src = nodeMap.get(e.from);
                  return (
                    <button
                      key={i}
                      type="button"
                      className="graph-link-btn"
                      onClick={() => setSelectedId(e.from)}
                    >
                      <span className="badge b-muted">{e.relation}</span>
                      <span className="mono" style={{ fontSize: 11.5 }}>
                        {src?.label || e.from}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}

            <div className="stat-label" style={{ marginBottom: 6 }}>
              {t(lang, "graphDownstream")} ({outgoingEdges.length})
            </div>
            {outgoingEdges.length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>—</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {outgoingEdges.map((e, i) => {
                  const dst = nodeMap.get(e.to);
                  return (
                    <button
                      key={i}
                      type="button"
                      className="graph-link-btn"
                      onClick={() => setSelectedId(e.to)}
                    >
                      <span className="badge b-cyan">{e.relation}</span>
                      <span className="mono" style={{ fontSize: 11.5 }}>
                        {dst?.label || e.to}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
