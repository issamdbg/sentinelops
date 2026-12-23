"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  ShieldCheck,
  ShieldEllipsis,
} from "lucide-react";

import { Button } from "@/components/Button";
import { ErrorBanner, Spinner } from "@/components/Feedback";
import { Field, inputClass } from "@/components/FormField";
import { describeApiError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

function safeDestination(raw: string | null): string {
  if (!raw) return "/dashboard";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/login")) return "/dashboard";
  return raw;
}

const HIGHLIGHTS = [
  "Centralised asset inventory with risk-weighted posture scoring",
  "Scanner ingestion for Trivy, OWASP ZAP and generic JSON reports",
  "Live alert stream with rule-based anomaly detection",
  "Tamper-evident, hash-chained audit trail for every action",
];

export default function LoginView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { login, verifyMfa, user, loading: authLoading, notice } = useAuth();
  const destination = safeDestination(searchParams.get("next"));

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  useEffect(() => {
    if (!authLoading && user) {
      router.replace(destination);
    }
  }, [authLoading, user, destination, router]);

  const handleLogin = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (submitting) return;
      setError(null);
      if (!email.trim() || !password) {
        setError("Enter your email address and password.");
        return;
      }
      setSubmitting(true);
      try {
        const result = await login(email, password);
        if (result.mfaRequired) {
          setMfaToken(result.mfaToken);
          setMfaCode("");
          setPassword("");
        } else {
          router.replace(destination);
        }
      } catch (caught) {
        setError(describeApiError(caught));
      } finally {
        setSubmitting(false);
      }
    },
    [email, password, submitting, login, router, destination],
  );

  const handleVerify = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (submitting || !mfaToken) return;
      setError(null);
      const code = mfaCode.trim();
      if (!code) {
        setError("Enter the 6-digit code from your authenticator app or a backup code.");
        return;
      }
      setSubmitting(true);
      try {
        await verifyMfa(mfaToken, code);
        router.replace(destination);
      } catch (caught) {
        setError(describeApiError(caught));
      } finally {
        setSubmitting(false);
      }
    },
    [mfaToken, mfaCode, submitting, verifyMfa, router, destination],
  );

  const resetMfa = () => {
    setMfaToken(null);
    setMfaCode("");
    setError(null);
  };

  return (
    <div className="grid min-h-screen bg-slate-950 lg:grid-cols-[1.05fr_1fr]">
      {/* Brand panel */}
      <aside className="grid-glow relative hidden flex-col justify-between overflow-hidden border-r border-slate-800/80 p-10 lg:flex xl:p-14">
        <div
          className="pointer-events-none absolute -right-24 top-1/4 h-96 w-96 rounded-full bg-indigo-600/10 blur-3xl"
          aria-hidden="true"
        />
        <div className="relative flex items-center gap-3">
          <span className="flex h-11 w-11 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-cyan-500 shadow-xl shadow-indigo-950/60">
            <ShieldCheck className="h-6 w-6 text-white" aria-hidden="true" />
          </span>
          <div>
            <p className="text-lg font-semibold tracking-tight text-slate-50">SentinelOps</p>
            <p className="text-[11px] font-medium uppercase tracking-[0.18em] text-slate-500">
              Security Posture Console
            </p>
          </div>
        </div>

        <div className="relative max-w-lg">
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-indigo-300/80">
            Defensive security operations
          </p>
          <h1 className="mt-4 text-4xl font-semibold leading-tight tracking-tight text-slate-50 xl:text-5xl">
            See your attack surface.
            <br />
            <span className="bg-gradient-to-r from-indigo-300 to-cyan-300 bg-clip-text text-transparent">
              Close the gaps faster.
            </span>
          </h1>
          <p className="mt-5 text-sm leading-relaxed text-slate-400">
            One console for vulnerability triage, alert response and audit evidence — built
            around least privilege and a tamper-evident trail.
          </p>
          <ul className="mt-8 space-y-3">
            {HIGHLIGHTS.map((item) => (
              <li key={item} className="flex items-start gap-3 text-sm text-slate-300">
                <span
                  className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400"
                  aria-hidden="true"
                />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <p className="relative text-xs text-slate-500">
          Defensive platform · ingests only your own scanner output and application logs
        </p>
      </aside>

      {/* Form panel */}
      <main className="flex items-center justify-center px-4 py-10 sm:px-8">
        <div className="w-full max-w-md">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 to-cyan-500 shadow-lg shadow-indigo-950/60">
              <ShieldCheck className="h-5 w-5 text-white" aria-hidden="true" />
            </span>
            <div>
              <p className="text-base font-semibold tracking-tight text-slate-50">SentinelOps</p>
              <p className="text-[11px] font-medium uppercase tracking-[0.16em] text-slate-500">
                Security Console
              </p>
            </div>
          </div>

          <div className="panel p-6 sm:p-8">
            {mfaToken ? (
              <>
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
                  <KeyRound className="h-5 w-5" aria-hidden="true" />
                </div>
                <h2 className="mt-5 text-xl font-semibold tracking-tight text-slate-50">
                  Two-factor verification
                </h2>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-400">
                  Enter the 6-digit code from your authenticator app, or use one of your
                  single-use backup codes.
                </p>

                {error ? (
                  <ErrorBanner
                    className="mt-5"
                    title="Verification failed"
                    message={error}
                    onDismiss={() => setError(null)}
                  />
                ) : null}

                <form onSubmit={handleVerify} className="mt-6 space-y-5" noValidate>
                  <Field
                    label="Authentication or backup code"
                    htmlFor="mfa-code"
                    hint="Backup codes look like ABCD-EFGH. The verification challenge expires after 5 minutes."
                  >
                    <input
                      id="mfa-code"
                      name="code"
                      type="text"
                      inputMode="text"
                      autoComplete="one-time-code"
                      autoCapitalize="characters"
                      spellCheck={false}
                      maxLength={32}
                      required
                      autoFocus
                      value={mfaCode}
                      onChange={(event) => setMfaCode(event.target.value)}
                      placeholder="123456"
                      aria-describedby="mfa-code-hint"
                      className={`${inputClass} h-11 text-center font-mono text-lg tracking-[0.35em] placeholder:tracking-[0.35em] placeholder:text-slate-600`}
                    />
                  </Field>
                  <Button type="submit" size="lg" loading={submitting} className="w-full">
                    {submitting ? "Verifying…" : "Verify & continue"}
                  </Button>
                </form>

                <button
                  type="button"
                  onClick={resetMfa}
                  disabled={submitting}
                  className="mt-5 inline-flex items-center gap-1.5 rounded-md text-sm font-medium text-slate-400 transition-colors hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 disabled:opacity-50"
                >
                  <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                  Use a different account
                </button>
              </>
            ) : (
              <>
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
                  <Lock className="h-5 w-5" aria-hidden="true" />
                </div>
                <h2 className="mt-5 text-xl font-semibold tracking-tight text-slate-50">
                  Sign in to your workspace
                </h2>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-400">
                  Authenticate with your SentinelOps account to review findings, assets and
                  alerts.
                </p>

                {notice ? (
                  <div
                    role="status"
                    className="mt-5 rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-sm text-amber-100"
                  >
                    {notice}
                  </div>
                ) : null}

                {error ? (
                  <ErrorBanner
                    className="mt-5"
                    title="Sign-in failed"
                    message={error}
                    onDismiss={() => setError(null)}
                  />
                ) : null}

                <form onSubmit={handleLogin} className="mt-6 space-y-4" noValidate>
                  <Field label="Email address" htmlFor="email">
                    <div className="relative">
                      <Mail
                        className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                        aria-hidden="true"
                      />
                      <input
                        id="email"
                        name="email"
                        type="email"
                        autoComplete="username"
                        required
                        autoFocus
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        placeholder="you@company.example"
                        aria-invalid={error ? true : undefined}
                        className={`${inputClass} h-10 pl-9`}
                      />
                    </div>
                  </Field>
                  <Field label="Password" htmlFor="password">
                    <div className="relative">
                      <Lock
                        className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                        aria-hidden="true"
                      />
                      <input
                        id="password"
                        name="password"
                        type={showPassword ? "text" : "password"}
                        autoComplete="current-password"
                        required
                        value={password}
                        onChange={(event) => setPassword(event.target.value)}
                        placeholder="Enter your password"
                        aria-invalid={error ? true : undefined}
                        className={`${inputClass} h-10 pl-9 pr-10`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((current) => !current)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                        aria-pressed={showPassword}
                        className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                      >
                        {showPassword ? (
                          <EyeOff className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <Eye className="h-4 w-4" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                  </Field>

                  <Button type="submit" size="lg" loading={submitting} className="mt-1 w-full">
                    {submitting ? "Signing in…" : "Sign in"}
                  </Button>
                </form>

                <div className="mt-6 flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5 text-xs leading-relaxed text-slate-400">
                  <ShieldEllipsis className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                  <p>
                    Use the seeded demo account documented in the README. Sign-in attempts are
                    rate-limited and recorded in the audit trail.
                  </p>
                </div>
              </>
            )}
          </div>

          <p className="mt-6 text-center text-xs text-slate-500">
            Sessions use short-lived access tokens with rotating refresh tokens.
          </p>
        </div>
      </main>
    </div>
  );
}

export function LoginFallback() {
  return (
    <div className="grid-glow flex min-h-screen items-center justify-center bg-slate-950">
      <Spinner className="h-5 w-5" label="Loading sign-in…" />
    </div>
  );
}
