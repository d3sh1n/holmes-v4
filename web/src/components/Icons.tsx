import type { CSSProperties, ReactNode } from "react";

export interface IconProps {
  size?: number;
  className?: string;
  title?: string;
  style?: CSSProperties;
}

function SvgBase({
  size = 15,
  className,
  title,
  style,
  children,
}: IconProps & { children: ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      style={{ flexShrink: 0, ...style }}
      aria-hidden={title ? undefined : true}
      role={title ? "img" : undefined}
    >
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  );
}

/** Geometric optical crosshair & diamond prism brand mark for Holmes v4. */
export function HolmesMark({ size = 18, className, title, style }: IconProps) {
  return (
    <SvgBase size={size} className={className} title={title} style={style}>
      <path d="M12 3.5L20.5 12L12 20.5L3.5 12Z" />
      <circle cx="12" cy="12" r="2.6" />
      <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
    </SvgBase>
  );
}

export function IconDashboard(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="3" y="3" width="7.5" height="7.5" rx="1.5" />
      <rect x="13.5" y="3" width="7.5" height="4.5" rx="1.5" />
      <rect x="13.5" y="10.5" width="7.5" height="10.5" rx="1.5" />
      <rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5" />
    </SvgBase>
  );
}

export function IconLayers(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 3L2.5 8L12 13L21.5 8L12 3Z" />
      <path d="M2.5 12.5L12 17.5L21.5 12.5" />
      <path d="M2.5 17L12 22L21.5 17" />
    </SvgBase>
  );
}

export function IconFolderGit(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M3 6.5A2 2 0 0 1 5 4.5h4.2l2 2.2H19a2 2 0 0 1 2 2v9.8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6.5Z" />
      <circle cx="10" cy="13.5" r="1.5" />
      <circle cx="15" cy="11.5" r="1.5" />
      <circle cx="15" cy="15.5" r="1.5" />
      <path d="M11.5 13.5h2M13.5 13.5v-2M13.5 13.5v2" />
    </SvgBase>
  );
}

export function IconShieldAlert(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 2.8L4.5 6v5.6c0 5 3.2 8.9 7.5 10.4 4.3-1.5 7.5-5.4 7.5-10.4V6L12 2.8Z" />
      <path d="M12 8.5v4.5" />
      <path d="M12 16.2h.01" />
    </SvgBase>
  );
}

export function IconBrainCircuit(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 4.5a3.5 3.5 0 0 0-6.2 2.2A3.5 3.5 0 0 0 4 10a3.8 3.8 0 0 0 1.4 6.6A3.2 3.2 0 0 0 12 19V4.5Z" />
      <path d="M12 4.5a3.5 3.5 0 0 1 6.2 2.2A3.5 3.5 0 0 1 20 10a3.8 3.8 0 0 1-1.4 6.6A3.2 3.2 0 0 1 12 19" />
      <path d="M12 9h3.5M12 13.5h4" />
      <circle cx="16.5" cy="9" r="1" />
      <circle cx="17" cy="13.5" r="1" />
    </SvgBase>
  );
}

export function IconSliders(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M4 6h9M17 6h3" />
      <circle cx="15" cy="6" r="2" />
      <path d="M4 12h3M11 12h9" />
      <circle cx="9" cy="12" r="2" />
      <path d="M4 18h11M19 18h1" />
      <circle cx="17" cy="18" r="2" />
    </SvgBase>
  );
}

export function IconPlay(props: IconProps) {
  return (
    <SvgBase {...props}>
      <polygon points="6.5 4.5 19.5 12 6.5 19.5 6.5 4.5" />
    </SvgBase>
  );
}

export function IconSquare(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="5.5" y="5.5" width="13" height="13" rx="2" />
    </SvgBase>
  );
}

export function IconPause(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="6.5" y="5" width="3.8" height="14" rx="1" />
      <rect x="13.7" y="5" width="3.8" height="14" rx="1" />
    </SvgBase>
  );
}

export function IconRefresh(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M20 11a8 8 0 0 0-14.6-4.5L4 8" />
      <path d="M4 4v4h4" />
      <path d="M4 13a8 8 0 0 0 14.6 4.5L20 16" />
      <path d="M20 20v-4h-4" />
    </SvgBase>
  );
}

export function IconPlus(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 5v14M5 12h14" />
    </SvgBase>
  );
}

export function IconX(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M18 6L6 18M6 6l12 12" />
    </SvgBase>
  );
}

export function IconCheck(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M20 6.5L9.5 17 4.5 12" />
    </SvgBase>
  );
}

export function IconAlertTriangle(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M10.3 3.9L2.6 17.5a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
      <path d="M12 9v4.5" />
      <path d="M12 16.8h.01" />
    </SvgBase>
  );
}

export function IconTerminal(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M7 9l3.5 3L7 15" />
      <path d="M12.5 15H17" />
    </SvgBase>
  );
}

export function IconGlobe(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3.5 12h17" />
      <path d="M12 3a13.8 13.8 0 0 1 3.6 9 13.8 13.8 0 0 1-3.6 9 13.8 13.8 0 0 1-3.6-9A13.8 13.8 0 0 1 12 3Z" />
    </SvgBase>
  );
}

export function IconActivity(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M21 12h-3.8l-2.7 7.5-5-15L6.8 12H3" />
    </SvgBase>
  );
}

export function IconCompass(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="9" />
      <polygon points="15.8 8.2 13.6 13.6 8.2 15.8 10.4 10.4 15.8 8.2" />
    </SvgBase>
  );
}

export function IconGitBranch(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M6 3v12" />
      <circle cx="18" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <circle cx="6" cy="6" r="2.5" />
      <path d="M18 8.5a7.5 7.5 0 0 1-7.5 7.5H8.5" />
    </SvgBase>
  );
}

export function IconCode(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M16 18l5-6-5-6" />
      <path d="M8 6L3 12l5 6" />
      <path d="M13.5 4.5l-3 15" />
    </SvgBase>
  );
}

export function IconLock(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="4.5" y="11" width="15" height="9.5" rx="2" />
      <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
    </SvgBase>
  );
}

export function IconCopy(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2" />
      <path d="M5.5 15.5H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8.5a2 2 0 0 1 2 2v.5" />
    </SvgBase>
  );
}

export function IconSend(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M21 3L10 14" />
      <path d="M21 3l-6.8 18-4.2-7-7-4.2L21 3Z" />
    </SvgBase>
  );
}

export function IconSparkles(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M11 3l1.9 5.1L18 10l-5.1 1.9L11 17l-1.9-5.1L4 10l5.1-1.9L11 3Z" />
      <path d="M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8.8-2.2Z" />
    </SvgBase>
  );
}

export function IconSearch(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="11" cy="11" r="7" />
      <path d="M20 20l-3.8-3.8" />
    </SvgBase>
  );
}

export function IconMaximize(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M15 4h5v5M9 20H4v-5M20 4l-6 6M4 20l6-6" />
    </SvgBase>
  );
}

export function IconMinimize(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M4 14h6v6M20 10h-6V4M14 10l6-6M10 14l-6 6" />
    </SvgBase>
  );
}

export function IconArrowLeft(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M19 12H5" />
      <path d="M11.5 18.5L5 12l6.5-6.5" />
    </SvgBase>
  );
}

export function IconChevronRight(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M9 6l6 6-6 6" />
    </SvgBase>
  );
}

export function IconCornerDownRight(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M15 10l5 5-5 5" />
      <path d="M4 4v7a4 4 0 0 0 4 4h12" />
    </SvgBase>
  );
}

export function IconTrash(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M4 6.5h16" />
      <path d="M9.5 6.5V4.5a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v2" />
      <path d="M6.5 6.5l.8 12.2a2 2 0 0 0 2 1.8h5.4a2 2 0 0 0 2-1.8l.8-12.2" />
      <path d="M10 11v5.5M14 11v5.5" />
    </SvgBase>
  );
}

export function IconFileText(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M14 3H6.5A2 2 0 0 0 4.5 5v14a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8.5L14 3Z" />
      <path d="M14 3v5.5h5.5" />
      <path d="M8.5 13h7M8.5 16.5h5" />
    </SvgBase>
  );
}

export function IconUpload(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <path d="M17 8l-5-5-5 5" />
      <path d="M12 3v12" />
    </SvgBase>
  );
}

export interface SwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: ReactNode;
  disabled?: boolean;
  size?: "sm" | "md";
  title?: string;
  className?: string;
}

/** Accessible controlled Switch primitive built on `<button type="button" role="switch">`. */
export function Switch({
  checked,
  onChange,
  label,
  disabled = false,
  size = "md",
  title,
  className,
}: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      title={title}
      className={`ui-switch ui-switch-${size} ${checked ? "is-checked" : ""}${
        className ? ` ${className}` : ""
      }`}
      onClick={() => {
        if (!disabled) {
          onChange(!checked);
        }
      }}
    >
      <span className="ui-switch-track" aria-hidden="true">
        <span className="ui-switch-thumb" />
      </span>
      {label ? <span className="ui-switch-label">{label}</span> : null}
    </button>
  );
}
