import { useEffect, useMemo, useRef, useState } from "react";
import { t, type Lang } from "../i18n";
import type { AttackGraphView } from "../types";
import { IconX } from "./Icons";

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
  goal: "#A1A1AA",
  target: "#E4E4E7",
  product_model: "#71717A",
  invariant: "#A1A1AA",
  hypothesis: "#F59E0B",
  primitive: "#10B981",
  gap: "#F59E0B",
  intent: "#A1A1AA",
  approval: "#F59E0B",
  finding: "#EF4444",
};

const ALL_KINDS = Object.keys(NODE_COLOR);

export function AttackGraph({ graph, lang }: { graph: AttackGraphView; lang: Lang }) {
  const [zoom, setZoom] = useState(0.92);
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

  const colWidth = 216;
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
                className={`filter-chip mono ${active ? "active" : ""}`}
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
        <div className="row" style={{ gap: 8 }}>
          <span className="muted" style={{ fontSize: 11.5 }}>
            {t(lang, "graphClickHint")}
          </span>
          <div className="graph-zoom-dock">
            <button
              type="button"
              className="btn-ghost-xs mono"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
            >
              −
            </button>
            <span className="mono text-secondary" style={{ fontSize: 11, minWidth: 36, textAlign: "center" }}>
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              className="btn-ghost-xs mono"
              onClick={() => setZoom((z) => Math.min(1.9, Number((z + 0.15).toFixed(2))))}
            >
              +
            </button>
            <button
              type="button"
              className="btn-ghost-xs"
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
            <button type="button" className="btn-ghost-xs mono" onClick={() => setZoom(1)}>
              100%
            </button>
          </div>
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
              <pattern id="obsidian-dots" width="18" height="18" patternUnits="userSpaceOnUse">
                <circle cx="2" cy="2" r="1" fill="#27272A" />
              </pattern>
              <marker
                id="holmes-arrow"
                markerWidth="7"
                markerHeight="7"
                refX="6"
                refY="2.5"
                orient="auto"
              >
                <path d="M0,0 L6,2.5 L0,5 Z" fill="#52525B" />
              </marker>
              <marker
                id="holmes-arrow-hi"
                markerWidth="7"
                markerHeight="7"
                refX="6"
                refY="2.5"
                orient="auto"
              >
                <path d="M0,0 L6,2.5 L0,5 Z" fill="#F4F4F5" />
              </marker>
            </defs>

            <rect width={width} height={height} fill="url(#obsidian-dots)" />

            <g>
              {visibleEdges.map((e, idx) => {
                const p1 = pos.get(e.from);
                const p2 = pos.get(e.to);
                if (!p1 || !p2) return null;
                const x1 = p1.x + 90;
                const y1 = p1.y;
                const x2 = p2.x - 90;
                const y2 = p2.y;
                const dx = Math.max(36, Math.abs(x2 - x1) * 0.45);
                const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
                const isLit =
                  !highlightedIds || (highlightedIds.has(e.from) && highlightedIds.has(e.to));
                const mx = (x1 + x2) / 2;
                const my = (y1 + y2) / 2;
                return (
                  <g key={idx} opacity={isLit ? 1 : 0.16}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={highlightedIds && isLit ? "#F4F4F5" : "#3F3F46"}
                      strokeWidth={highlightedIds && isLit ? 1.8 : 1.2}
                      markerEnd={
                        highlightedIds && isLit ? "url(#holmes-arrow-hi)" : "url(#holmes-arrow)"
                      }
                    />
                    <text
                      x={mx}
                      y={my - 5}
                      fill={highlightedIds && isLit ? "#E4E4E7" : "#71717A"}
                      fontSize="9.5"
                      fontFamily='var(--mono)'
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
                const color = NODE_COLOR[n.kind] || "#A1A1AA";
                const label = n.label.length > 23 ? `${n.label.slice(0, 22)}…` : n.label;
                const isSelected = selectedId === n.id;
                const isLit = !highlightedIds || highlightedIds.has(n.id);
                return (
                  <g
                    key={n.id}
                    data-graph-node="true"
                    transform={`translate(${p.x - 90}, ${p.y - 24})`}
                    opacity={isLit ? 1 : 0.22}
                    style={{ cursor: "pointer" }}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSelectedId((prev) => (prev === n.id ? null : n.id));
                    }}
                  >
                    <rect
                      width={180}
                      height={48}
                      rx={6}
                      fill={isSelected ? "#16161A" : "#111114"}
                      stroke={isSelected ? "#F4F4F5" : "#27272A"}
                      strokeWidth={isSelected ? 1.8 : 1}
                    />
                    <rect x={0.5} y={1} width={3} height={46} rx={1.5} fill={color} />
                    <text
                      x={11}
                      y={17}
                      fill={color}
                      fontSize="9"
                      fontWeight="600"
                      fontFamily="var(--mono)"
                    >
                      {n.kind.toUpperCase()} · {n.status}
                    </text>
                    <text x={11} y={34} fill="#F4F4F5" fontSize="11.2">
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
            <div className="row-between" style={{ marginBottom: 10 }}>
              <strong>{t(lang, "graphInspector")}</strong>
              <button
                type="button"
                className="btn-ghost-xs"
                aria-label={t(lang, "close")}
                onClick={() => setSelectedId(null)}
              >
                <IconX size={13} />
              </button>
            </div>
            <div className="row" style={{ gap: 6, marginBottom: 10 }}>
              <span className="badge mono">
                <span
                  className="sev-dot"
                  style={{ background: NODE_COLOR[selectedNode.kind] || "#A1A1AA" }}
                />
                {selectedNode.kind}
              </span>
              <span className="badge mono">{selectedNode.status}</span>
            </div>
            <div style={{ fontWeight: 600, marginBottom: 6, wordBreak: "break-word" }}>
              {selectedNode.label}
            </div>
            <div className="mono muted" style={{ fontSize: 11, marginBottom: 12 }}>
              ID: {selectedNode.id}
            </div>

            <div className="stat-label" style={{ marginBottom: 6 }}>
              {t(lang, "graphUpstream")} ({incomingEdges.length})
            </div>
            {incomingEdges.length === 0 ? (
              <div className="muted" style={{ fontSize: 12, marginBottom: 10 }}>
                —
              </div>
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
                      <span className="badge mono">{e.relation}</span>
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
              <div className="muted" style={{ fontSize: 12 }}>
                —
              </div>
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
                      <span className="badge mono">{e.relation}</span>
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
