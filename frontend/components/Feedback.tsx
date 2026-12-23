import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Loader2, RefreshCw, ShieldAlert, X } from "lucide-react";

export function Spinner({
  className = "h-4 w-4",
  label,
}: {
  className?: string;
  label?: string;
}) {
  return (
    <span className="inline-flex items-center gap-2" role="status" aria-label={label ?? "Loading"}>
      <Loader2 className={`${className} animate-spin`} aria-hidden="true" />
      {label ? <span className="text-sm text-slate-400">{label}</span> : null}
    </span>
  );
}

export function ErrorBanner({
  message,
  title = "Something went wrong",
  onRetry,
  onDismiss,
  className = "",
}: {
  message: string;
  title?: string;
  onRetry?: () => void;
  onDismiss?: () => void;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-100 ${className}`}
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p className="font-semibold text-rose-200">{title}</p>
        <p className="mt-0.5 break-words text-rose-100/85">{message}</p>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 px-2 py-1 text-xs font-medium text-rose-200 transition-colors hover:bg-rose-500/10"
        >
          <RefreshCw className="h-3 w-3" aria-hidden="true" />
          Retry
        </button>
      ) : null}
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss error"
          className="rounded-md p-1 text-rose-300 transition-colors hover:bg-rose-500/10"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}

export function InfoBanner({
  children,
  tone = "info",
  className = "",
}: {
  children: ReactNode;
  tone?: "info" | "success" | "warning";
  className?: string;
}) {
  const styles = {
    info: "border-indigo-500/30 bg-indigo-950/25 text-indigo-100",
    success: "border-emerald-500/30 bg-emerald-950/25 text-emerald-100",
    warning: "border-amber-500/30 bg-amber-950/25 text-amber-100",
  }[tone];
  return (
    <div role="note" className={`rounded-xl border px-4 py-3 text-sm ${styles} ${className}`}>
      {children}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
  className = "",
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center gap-3 px-6 py-14 text-center ${className}`}
    >
      <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-900/70 text-slate-400">
        {icon ?? <Inbox className="h-5 w-5" aria-hidden="true" />}
      </div>
      <div className="max-w-sm space-y-1">
        <p className="text-sm font-semibold text-slate-200">{title}</p>
        {description ? <p className="text-sm leading-relaxed text-slate-400">{description}</p> : null}
      </div>
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

export function AccessDenied({
  title = "Administrator access required",
  description = "This area is restricted to administrators. The audit trail and chain verification endpoints enforce the admin role server-side.",
}: {
  title?: string;
  description?: string;
}) {
  return (
    <div className="panel grid-glow flex flex-col items-center px-6 py-20 text-center">
      <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-rose-500/30 bg-rose-500/10 text-rose-300">
        <ShieldAlert className="h-7 w-7" aria-hidden="true" />
      </div>
      <h2 className="mt-5 text-lg font-semibold text-slate-100">{title}</h2>
      <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-400">{description}</p>
      <p className="mt-4 rounded-md border border-slate-800 bg-slate-900/70 px-3 py-1 font-mono text-xs text-slate-400">
        HTTP 403 · Forbidden
      </p>
    </div>
  );
}
