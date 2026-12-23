import type { ReactNode } from "react";
import type { Tone } from "@/lib/format";
import {
  CRITICALITY_LABELS,
  CRITICALITY_TONE,
  ROLE_TONE,
  SEVERITY_LABELS,
  SEVERITY_TONE,
  STATE_LABELS,
  STATE_TONE,
  alertRuleName,
} from "@/lib/format";
import type { Criticality, Role, Severity } from "@/lib/types";

const TONE_CLASSES: Record<Tone, string> = {
  neutral: "border-slate-700/80 bg-slate-800/60 text-slate-300",
  info: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  accent: "border-indigo-500/30 bg-indigo-500/10 text-indigo-300",
  cyan: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  danger: "border-orange-500/35 bg-orange-500/10 text-orange-300",
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
};

const DOT_CLASSES: Record<Tone, string> = {
  neutral: "bg-slate-400",
  info: "bg-sky-400",
  accent: "bg-indigo-400",
  cyan: "bg-cyan-400",
  success: "bg-emerald-400",
  warning: "bg-amber-400",
  danger: "bg-orange-400",
  critical: "bg-rose-400",
};

export function Badge({
  tone = "neutral",
  children,
  className = "",
  dot = false,
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  dot?: boolean;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-semibold leading-5 tracking-wide ${TONE_CLASSES[tone]} ${className}`}
    >
      {dot ? (
        <span className={`h-1.5 w-1.5 rounded-full ${DOT_CLASSES[tone]}`} aria-hidden="true" />
      ) : null}
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const key = String(severity).toLowerCase();
  const label = SEVERITY_LABELS[key as Severity] ?? key;
  return <Badge tone={SEVERITY_TONE[key] ?? "neutral"}>{label}</Badge>;
}

export function StateBadge({ state }: { state: string }) {
  const key = String(state).toLowerCase();
  const label = STATE_LABELS[key as keyof typeof STATE_LABELS] ?? key.replace(/_/g, " ");
  return <Badge tone={STATE_TONE[key] ?? "neutral"}>{label}</Badge>;
}

export function CriticalityBadge({ criticality }: { criticality: Criticality | string }) {
  const key = String(criticality).toLowerCase();
  const label = CRITICALITY_LABELS[key as Criticality] ?? key;
  return <Badge tone={CRITICALITY_TONE[key] ?? "neutral"}>{label}</Badge>;
}

export function RoleBadge({ role }: { role: Role | string }) {
  const key = String(role).toLowerCase() as Role;
  const label = key ? key.charAt(0).toUpperCase() + key.slice(1) : "Unknown";
  return (
    <Badge tone={ROLE_TONE[key] ?? "neutral"} className="uppercase">
      {label}
    </Badge>
  );
}

export function RuleBadge({ ruleId }: { ruleId: string }) {
  const code = String(ruleId || "").toUpperCase();
  return (
    <Badge tone="cyan" title={alertRuleName(code) === code ? undefined : alertRuleName(code)}>
      <span className="font-mono">{code || "—"}</span>
      <span className="font-normal normal-case text-slate-300">{alertRuleName(code)}</span>
    </Badge>
  );
}

export function OverdueBadge() {
  return (
    <Badge tone="critical" dot>
      SLA Breach
    </Badge>
  );
}
