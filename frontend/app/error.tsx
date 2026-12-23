"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="grid-glow flex min-h-screen items-center justify-center bg-slate-950 px-6 py-16">
      <div className="panel w-full max-w-lg p-8 text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-rose-500/30 bg-rose-500/10 text-rose-300">
          <AlertTriangle className="h-7 w-7" aria-hidden="true" />
        </div>
        <h1 className="mt-5 text-xl font-semibold tracking-tight text-slate-50">
          The console hit an unexpected error
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-400">
          Something went wrong while rendering this view. Your session is unaffected — try again,
          and if the problem persists check the browser console and the API status.
        </p>
        {error.digest ? (
          <p className="mt-3 font-mono text-xs text-slate-500">Reference: {error.digest}</p>
        ) : null}
        <button
          type="button"
          onClick={reset}
          className="mt-6 inline-flex h-9 items-center justify-center gap-2 rounded-lg border border-indigo-400/30 bg-indigo-500 px-3.5 text-sm font-medium text-white transition-colors hover:bg-indigo-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950"
        >
          <RotateCcw className="h-4 w-4" aria-hidden="true" />
          Try again
        </button>
      </div>
    </div>
  );
}
