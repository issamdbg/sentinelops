import type { ReactNode } from "react";

export function ChartCard({
  title,
  subtitle,
  action,
  children,
  className = "",
  bodyClassName = "",
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`panel flex flex-col p-5 ${className}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          {subtitle ? <p className="mt-1 text-xs leading-relaxed text-slate-400">{subtitle}</p> : null}
        </div>
        {action ? <div className="shrink-0">{action}</div> : null}
      </div>
      <div className={`mt-4 min-h-0 flex-1 ${bodyClassName}`}>{children}</div>
    </section>
  );
}

export const chartTooltipStyle = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: "0.625rem",
  fontSize: "12px",
  color: "#e2e8f0",
  boxShadow: "0 12px 32px rgba(0, 0, 0, 0.5)",
} as const;

export const chartTooltipLabelStyle = { color: "#cbd5e1", fontWeight: 600 } as const;
export const chartAxisTick = { fill: "#94a3b8", fontSize: 11 } as const;
export const chartGridStroke = "#1e293b" as const;
