import { useEffect, useState } from "react";
import { t, type Lang } from "../i18n";
import type { WebIntelPolicy } from "../types";
import { IconChevronRight, Switch } from "./Icons";

const splitList = (text: string) =>
  text
    .split(/[,，\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);

const sameList = (a: string[], b: string[]) =>
  a.length === b.length && a.every((v, idx) => v === b[idx]);

function DomainListInput({
  items,
  onChange,
  disabled,
  placeholder,
}: {
  items: string[];
  onChange: (next: string[]) => void;
  disabled?: boolean;
  placeholder?: string;
}) {
  const [draft, setDraft] = useState(() => items.join(", "));
  useEffect(() => {
    if (!sameList(splitList(draft), items)) {
      setDraft(items.join(", "));
    }
    // Sync only when external `items` diverges from what `draft` parses to,
    // preserving trailing commas/spaces while the operator is actively typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items]);

  return (
    <input
      className="input mono"
      disabled={disabled}
      value={draft}
      placeholder={placeholder}
      onChange={(e) => {
        const nextText = e.target.value;
        setDraft(nextText);
        const parsed = splitList(nextText);
        if (!sameList(parsed, items)) {
          onChange(parsed);
        }
      }}
      onBlur={() => setDraft(items.join(", "))}
    />
  );
}

const toCount = (raw: string, backstop: number) => {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : backstop;
};

/**
 * `#90`: editor for the Operator-only web vulnerability-intel policy. The closed position is
 * the default; the two risk-acceptance switches only matter once intel has been ingested.
 */
export function WebIntelPolicyEditor({
  value,
  onChange,
  lang,
  disabled = false,
}: {
  value: WebIntelPolicy;
  onChange: (next: WebIntelPolicy) => void;
  lang: Lang;
  disabled?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const patch = (part: Partial<WebIntelPolicy>) => onChange({ ...value, ...part });
  return (
    <div className="web-intel-editor">
      <div className="row">
        <Switch
          disabled={disabled}
          checked={value.enabled}
          onChange={(enabled) => patch({ enabled })}
          label={t(lang, "webIntelEnabledLabel")}
        />
        <button
          type="button"
          className="btn-ghost-xs"
          onClick={() => setExpanded((open) => !open)}
          aria-expanded={expanded}
        >
          <IconChevronRight
            size={13}
            style={{
              transform: expanded ? "rotate(90deg)" : "none",
              transition: "transform 0.12s ease",
            }}
          />
          {expanded ? t(lang, "webIntelHideDetails") : t(lang, "webIntelShowDetails")}
        </button>
      </div>
      <div className="mono web-intel-hint">{t(lang, "webIntelHint")}</div>
      {expanded && (
        <div className="web-intel-grid">
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelAllowedDomainsLabel")}</label>
            <DomainListInput
              disabled={disabled}
              items={value.allowed_domains}
              onChange={(allowed_domains) => patch({ allowed_domains })}
              placeholder="nvd.nist.gov, github.com"
            />
          </div>
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelExcludedDomainsLabel")}</label>
            <DomainListInput
              disabled={disabled}
              items={value.excluded_domains}
              onChange={(excluded_domains) => patch({ excluded_domains })}
            />
          </div>
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelFetchHostsLabel")}</label>
            <DomainListInput
              disabled={disabled}
              items={value.fetch_allowed_hosts}
              onChange={(fetch_allowed_hosts) => patch({ fetch_allowed_hosts })}
            />
          </div>
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelSearchModelLabel")}</label>
            <input
              className="input mono"
              disabled={disabled}
              value={value.search_model ?? ""}
              onChange={(e) => patch({ search_model: e.target.value.trim() || null })}
              placeholder="provider default"
            />
          </div>
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelMaxSearchesLabel")}</label>
            <input
              className="input mono"
              type="number"
              min={1}
              max={10000}
              disabled={disabled}
              value={value.max_searches_per_case}
              onChange={(e) =>
                patch({ max_searches_per_case: toCount(e.target.value, value.max_searches_per_case) })
              }
            />
          </div>
          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>{t(lang, "webIntelMaxFetchesLabel")}</label>
            <input
              className="input mono"
              type="number"
              min={1}
              max={10000}
              disabled={disabled}
              value={value.max_fetches_per_case}
              onChange={(e) =>
                patch({ max_fetches_per_case: toCount(e.target.value, value.max_fetches_per_case) })
              }
            />
          </div>
          <div className="web-intel-switches">
            <Switch
              size="sm"
              disabled={disabled}
              checked={value.enable_x_search}
              onChange={(enable_x_search) => patch({ enable_x_search })}
              label={t(lang, "webIntelXSearchLabel")}
            />
            <Switch
              size="sm"
              disabled={disabled}
              checked={value.allow_local_exec_after_intel}
              onChange={(allow_local_exec_after_intel) => patch({ allow_local_exec_after_intel })}
              label={t(lang, "webIntelExecAfterLabel")}
            />
            <Switch
              size="sm"
              disabled={disabled}
              checked={value.allow_auto_write_after_intel}
              onChange={(allow_auto_write_after_intel) => patch({ allow_auto_write_after_intel })}
              label={t(lang, "webIntelAutoWriteLabel")}
            />
          </div>
        </div>
      )}
    </div>
  );
}
