import { useState, type ReactNode } from "react";
import { t, type Lang } from "../i18n";
import { IconCheck, IconCopy } from "./Icons";

interface Block {
  type: "code" | "text";
  lang?: string;
  content: string;
}

function splitCodeBlocks(src: string): Block[] {
  const blocks: Block[] = [];
  const regex = /```([a-zA-Z0-9_+-]*)\n?([\s\S]*?)```/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(src)) !== null) {
    if (match.index > lastIdx) {
      blocks.push({ type: "text", content: src.slice(lastIdx, match.index) });
    }
    blocks.push({
      type: "code",
      lang: match[1] || "text",
      content: match[2].replace(/\n$/, ""),
    });
    lastIdx = regex.lastIndex;
  }
  if (lastIdx < src.length) {
    blocks.push({ type: "text", content: src.slice(lastIdx) });
  }
  return blocks;
}

function renderInline(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const regex = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let key = 0;
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) {
      nodes.push(text.slice(last, m.index));
    }
    const token = m[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <code key={key++} className="md-inline-code">
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(<strong key={key++}>{token.slice(2, -2)}</strong>);
    }
    last = regex.lastIndex;
  }
  if (last < text.length) {
    nodes.push(text.slice(last));
  }
  return nodes;
}

function CodeBlock({ code, codeLang, lang }: { code: string; codeLang: string; lang: Lang }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="md-code-wrap">
      <div className="md-code-head">
        <span className="mono">{codeLang}</span>
        <button
          type="button"
          className="btn-ghost-xs"
          onClick={() => {
            navigator.clipboard?.writeText(code).catch(() => {});
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
          {copied ? t(lang, "copied") : t(lang, "copy")}
        </button>
      </div>
      <pre className="md-code-pre">{code}</pre>
    </div>
  );
}

export function MarkdownView({ text, lang }: { text: string; lang: Lang }) {
  const blocks = splitCodeBlocks(text);
  return (
    <div className="md-root">
      {blocks.map((block, bIdx) => {
        if (block.type === "code") {
          return (
            <CodeBlock
              key={bIdx}
              code={block.content}
              codeLang={block.lang || "code"}
              lang={lang}
            />
          );
        }
        const lines = block.content.split("\n");
        return (
          <div key={bIdx} className="md-text-block">
            {lines.map((line, lIdx) => {
              const trimmed = line.trim();
              if (!trimmed) return <div key={lIdx} className="md-spacer" />;
              if (trimmed === "---" || trimmed === "***") {
                return <hr key={lIdx} className="md-hr" />;
              }
              if (trimmed.startsWith("### ")) {
                return (
                  <div key={lIdx} className="md-h3">
                    {renderInline(trimmed.slice(4))}
                  </div>
                );
              }
              if (trimmed.startsWith("## ")) {
                return (
                  <div key={lIdx} className="md-h2">
                    {renderInline(trimmed.slice(3))}
                  </div>
                );
              }
              if (trimmed.startsWith("# ")) {
                return (
                  <div key={lIdx} className="md-h1">
                    {renderInline(trimmed.slice(2))}
                  </div>
                );
              }
              if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
                return (
                  <div key={lIdx} className="md-li">
                    <span className="md-bullet-dot" aria-hidden="true" />
                    <span>{renderInline(trimmed.slice(2))}</span>
                  </div>
                );
              }
              if (/^\d+\.\s+/.test(trimmed)) {
                const match = trimmed.match(/^(\d+\.)\s+(.*)$/);
                return (
                  <div key={lIdx} className="md-li">
                    <span className="md-bullet mono">{match?.[1]}</span>
                    <span>{renderInline(match?.[2] || trimmed)}</span>
                  </div>
                );
              }
              if (trimmed.startsWith("> ")) {
                return (
                  <div key={lIdx} className="md-quote">
                    {renderInline(trimmed.slice(2))}
                  </div>
                );
              }
              return (
                <div key={lIdx} className="md-p">
                  {renderInline(line)}
                </div>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}
