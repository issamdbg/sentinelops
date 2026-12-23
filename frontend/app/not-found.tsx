import Link from "next/link";
import { ShieldQuestion } from "lucide-react";

export default function NotFound() {
  return (
    <div className="grid-glow flex min-h-screen items-center justify-center bg-slate-950 px-6 py-16">
      <div className="panel w-full max-w-md p-8 text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
          <ShieldQuestion className="h-7 w-7" aria-hidden="true" />
        </div>
        <p className="mt-5 font-mono text-xs font-semibold uppercase tracking-[0.2em] text-indigo-300/80">
          404 · Not found
        </p>
        <h1 className="mt-2 text-xl font-semibold tracking-tight text-slate-50">
          This console route does not exist
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-400">
          The page you requested is not part of SentinelOps. Return to the dashboard or sign in
          again if your session expired.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">
          <Link
            href="/dashboard"
            className="inline-flex h-9 items-center justify-center rounded-lg border border-indigo-400/30 bg-indigo-500 px-3.5 text-sm font-medium text-white transition-colors hover:bg-indigo-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950"
          >
            Go to dashboard
          </Link>
          <Link
            href="/login"
            className="inline-flex h-9 items-center justify-center rounded-lg border border-slate-700 bg-slate-950/40 px-3.5 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
          >
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
