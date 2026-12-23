import type { ReactNode } from "react";

export const inputClass =
  "h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/70 px-3 text-sm text-slate-100 " +
  "placeholder:text-slate-500 transition-colors hover:border-slate-600 " +
  "focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 " +
  "disabled:cursor-not-allowed disabled:opacity-50";

export const selectClass =
  "h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/70 px-3 pr-8 text-sm text-slate-100 " +
  "transition-colors hover:border-slate-600 focus:border-indigo-500 focus:outline-none " +
  "focus:ring-2 focus:ring-indigo-500/30 disabled:cursor-not-allowed disabled:opacity-50";

export const textareaClass =
  "min-h-[5.5rem] w-full rounded-lg border border-slate-700/90 bg-slate-950/70 px-3 py-2 text-sm " +
  "leading-relaxed text-slate-100 placeholder:text-slate-500 transition-colors hover:border-slate-600 " +
  "focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 " +
  "disabled:cursor-not-allowed disabled:opacity-50";

export const labelClass = "mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400";

export const checkboxClass =
  "h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-500 focus:ring-indigo-500/40";

export function Field({
  label,
  htmlFor,
  hint,
  optional,
  children,
  className = "",
}: {
  label: string;
  htmlFor: string;
  hint?: string;
  optional?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={className}>
      <label htmlFor={htmlFor} className={labelClass}>
        {label}
        {optional ? <span className="ml-1 normal-case tracking-normal text-slate-500">(optional)</span> : null}
      </label>
      {children}
      {hint ? (
        <p id={`${htmlFor}-hint`} className="mt-1.5 text-xs leading-relaxed text-slate-500">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

export function FormError({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p
      role="alert"
      className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-sm text-rose-200"
    >
      {message}
    </p>
  );
}
