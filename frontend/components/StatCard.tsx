import type { ReactNode } from "react";

const TONE_STYLES: Record<string, { ring: string; icon: string; bar: string }> = {
  indigo: {
    ring: "border-indigo-500/25 bg-indigo-500/10 text-indigo-300",
    icon: "text-indigo-300",
    bar: "bg-indigo-400",
  },
  cyan: {
    ring: "border-cyan-500/25 bg-cyan-500/10 text-cyan-300",
    icon: "text-cyan-300",
    bar: "bg-cyan-400",
  },
  rose: {
    ring: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    icon: "text-rose-300",
    bar: "bg-rose-400",
  },
  amber: {
    ring: "border-amber-500/25 bg-amber-500/10 text-amber-300",
    icon: "text-amber-300",
    bar: "bg-amber-400",
  },
  emerald: {
    ring: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
    icon: "text-emerald-300",
    bar: "bg-emerald-400",
  },
  slate: {
    ring: "border-slate-600/50 bg-slate-800/60 text-slate-300",
    icon: "text-slate-300",
    bar: "bg-slate-400",
  },
};

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "indigo",
  alert = false,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon: ReactNode;
  tone?: keyof typeof TONE_STYLES;
  alert?: boolean;
}) {
  const styles = TONE_STYLES[tone] ?? TONE_STYLES.indigo;
  return (
    <div
      className={`panel relative overflow-hidden p-4 ${
        alert ? "border-rose-500/35 ring-1 ring-inset ring-rose-500/10" : ""
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{label}</p>
        <span
          className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${styles.ring}`}
          aria-hidden="true"
        >
          {icon}
        </span>
      </div>
      <p className="mt-3 text-3xl font-semibold tracking-tight text-slate-50">{value}</p>
      {hint ? <p className="mt-2 text-xs leading-relaxed text-slate-400">{hint}</p> : null}
      <div className={`absolute inset-x-0 bottom-0 h-0.5 ${styles.bar} opacity-50`} aria-hidden="true" />
    </div>
  );
}
