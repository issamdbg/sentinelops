"use client";

import { useState, type FormEvent } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  QrCode,
  ShieldCheck,
  ShieldOff,
  Smartphone,
} from "lucide-react";
import { QRCodeSVG } from "qrcode.react";

import { Badge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { ErrorBanner } from "@/components/Feedback";
import { Field, FormError, inputClass } from "@/components/FormField";
import { useToast } from "@/components/Toast";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { copyToClipboard } from "@/lib/clipboard";
import type { MfaConfirmResponse, MfaEnrollResponse, User } from "@/lib/types";

import { DisableMfaModal } from "./DisableMfaModal";

type EnrollStep = "idle" | "enroll";

function downloadBackupCodes(codes: string[], email: string) {
  const lines = [
    "SentinelOps two-factor authentication backup codes",
    `Account: ${email}`,
    `Generated: ${new Date().toISOString()}`,
    "",
    "Each code can be used once. Store them offline in a secure place.",
    "",
    ...codes,
    "",
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "sentinelops-backup-codes.txt";
  anchor.rel = "noopener";
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function StepNumber({ value }: { value: number }) {
  return (
    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-indigo-500/30 bg-indigo-500/10 text-xs font-semibold text-indigo-200">
      {value}
    </span>
  );
}

export function MfaSection({
  profile,
  onProfileChanged,
}: {
  profile: User;
  onProfileChanged: () => Promise<void>;
}) {
  const { toast } = useToast();
  const [step, setStep] = useState<EnrollStep>("idle");
  const [enrollData, setEnrollData] = useState<MfaEnrollResponse | null>(null);
  const [confirmCode, setConfirmCode] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [backupCopied, setBackupCopied] = useState<"idle" | "copied" | "failed">("idle");
  const [secretCopied, setSecretCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [disableOpen, setDisableOpen] = useState(false);

  const enabled = profile.totp_enabled;

  const startEnrollment = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const data = await apiFetch<MfaEnrollResponse>("/auth/mfa/enroll", { method: "POST" });
      setEnrollData(data);
      setConfirmCode("");
      setSecretCopied(false);
      setStep("enroll");
    } catch (caught) {
      setError(describeApiError(caught));
    } finally {
      setBusy(false);
    }
  };

  const cancelEnrollment = () => {
    if (busy) return;
    setStep("idle");
    setEnrollData(null);
    setConfirmCode("");
    setError(null);
    setSecretCopied(false);
  };

  const handleConfirm = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    setError(null);
    const code = confirmCode.trim();
    if (!code) {
      setError("Enter the 6-digit code shown by your authenticator app.");
      return;
    }
    setBusy(true);
    try {
      const result = await apiFetch<MfaConfirmResponse>("/auth/mfa/confirm", {
        method: "POST",
        body: { code },
      });
      setBackupCodes(result.backup_codes);
      setBackupCopied("idle");
      setStep("idle");
      setEnrollData(null);
      setConfirmCode("");
      toast({
        title: "Two-factor authentication enabled",
        message: "Save your backup codes now — they are shown only once.",
        tone: "success",
      });
      await onProfileChanged();
    } catch (caught) {
      setError(describeApiError(caught));
    } finally {
      setBusy(false);
    }
  };

  const copySecret = async () => {
    if (!enrollData) return;
    const ok = await copyToClipboard(enrollData.secret);
    setSecretCopied(ok);
    if (!ok) setError("Clipboard access was blocked. Select and copy the secret manually.");
  };

  const copyBackupCodes = async () => {
    if (!backupCodes) return;
    const ok = await copyToClipboard(backupCodes.join("\n"));
    setBackupCopied(ok ? "copied" : "failed");
  };

  const finishBackupCodes = () => {
    setBackupCodes(null);
    setBackupCopied("idle");
    setError(null);
  };

  const handleDisabled = async () => {
    setDisableOpen(false);
    setError(null);
    toast({
      title: "Two-factor authentication disabled",
      message: "Sign-in now only requires your password.",
      tone: "info",
    });
    await onProfileChanged();
  };

  /* ------------------------------------------------------------- backup codes */
  if (backupCodes) {
    return (
      <section className="panel p-5 sm:p-6" aria-labelledby="mfa-heading">
        <div className="flex items-start gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <h2 id="mfa-heading" className="text-base font-semibold text-slate-100">
              Save your backup codes
            </h2>
            <p className="mt-0.5 text-sm text-slate-400">
              Two-factor authentication is now active for {profile.email}.
            </p>
          </div>
          <Badge tone="success" className="ml-auto">
            Shown once
          </Badge>
        </div>

        <div
          role="alert"
          className="mt-5 rounded-xl border border-amber-500/35 bg-amber-950/25 px-4 py-3 text-sm text-amber-100"
        >
          <p className="font-semibold">These 10 single-use codes will not be shown again</p>
          <p className="mt-1 text-xs leading-relaxed text-amber-100/80">
            Store them offline in a password manager or printed safe. Each code can replace your
            authenticator app once if you lose your device. They are invalidated when MFA is
            disabled or re-enrolled.
          </p>
        </div>

        <ul
          aria-label="Backup codes"
          className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-5"
        >
          {backupCodes.map((code, index) => (
            <li
              key={`${code}-${index}`}
              className="rounded-lg border border-slate-700/80 bg-slate-950/70 px-2 py-2.5 text-center font-mono text-sm font-semibold tracking-wider text-slate-100 select-all"
            >
              {code}
            </li>
          ))}
        </ul>

        <div className="mt-5 flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={() => void copyBackupCodes()}>
            {backupCopied === "copied" ? (
              <Check className="h-4 w-4 text-emerald-300" aria-hidden="true" />
            ) : (
              <Copy className="h-4 w-4" aria-hidden="true" />
            )}
            {backupCopied === "copied" ? "Copied all codes" : "Copy all codes"}
          </Button>
          <Button
            variant="outline"
            onClick={() => downloadBackupCodes(backupCodes, profile.email)}
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download .txt
          </Button>
          <Button className="ml-auto" onClick={finishBackupCodes}>
            I have saved my codes
          </Button>
        </div>
        {backupCopied === "failed" ? (
          <p role="alert" className="mt-3 text-xs text-rose-300">
            Clipboard access was blocked. Download the .txt file or copy each code manually before
            continuing.
          </p>
        ) : null}
      </section>
    );
  }

  /* ------------------------------------------------------------- enrollment */
  if (step === "enroll" && enrollData) {
    return (
      <section className="panel p-5 sm:p-6" aria-labelledby="mfa-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
              <QrCode className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <h2 id="mfa-heading" className="text-base font-semibold text-slate-100">
                Set up your authenticator app
              </h2>
              <p className="mt-0.5 text-sm text-slate-400">
                Scan the QR code, then confirm a live 6-digit code to finish enrollment.
              </p>
            </div>
          </div>
          <Badge tone="warning">Pending confirmation</Badge>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-[auto_1fr]">
          <div className="mx-auto rounded-2xl border border-slate-700 bg-white p-4 shadow-lg shadow-black/30 lg:mx-0">
            <QRCodeSVG
              value={enrollData.provisioning_uri}
              size={188}
              level="M"
              marginSize={0}
              bgColor="#ffffff"
              fgColor="#020617"
              title="TOTP enrollment QR code"
            />
          </div>

          <div className="min-w-0 space-y-5">
            <ol className="space-y-3 text-sm text-slate-300">
              <li className="flex items-start gap-3">
                <StepNumber value={1} />
                <p className="leading-relaxed">
                  Scan the QR code with any TOTP authenticator (1Password, Authy, Google
                  Authenticator, etc.).
                </p>
              </li>
              <li className="flex items-start gap-3">
                <StepNumber value={2} />
                <div className="min-w-0 flex-1">
                  <p className="leading-relaxed">
                    Or enter this setup key manually. Keep it private — anyone with it can
                    generate your codes:
                  </p>
                  <div className="mt-2 flex flex-col gap-2 rounded-xl border border-slate-700/80 bg-slate-950/80 p-2.5 sm:flex-row sm:items-center">
                    <code className="min-w-0 flex-1 select-all break-all font-mono text-sm tracking-wider text-cyan-200">
                      {enrollData.secret}
                    </code>
                    <Button
                      variant={secretCopied ? "secondary" : "outline"}
                      size="sm"
                      onClick={() => void copySecret()}
                      className="shrink-0 self-start sm:self-auto"
                    >
                      {secretCopied ? (
                        <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {secretCopied ? "Copied" : "Copy key"}
                    </Button>
                  </div>
                </div>
              </li>
              <li className="flex items-start gap-3">
                <StepNumber value={3} />
                <p className="leading-relaxed">
                  Enter the current code from the app below to confirm and receive backup codes.
                </p>
              </li>
            </ol>

            {error ? <FormError message={error} /> : null}

            <form onSubmit={handleConfirm} className="space-y-4" noValidate>
              <Field
                label="6-digit verification code"
                htmlFor="mfa-confirm-code"
                hint="Codes rotate every 30 seconds. Spaces are allowed."
              >
                <input
                  id="mfa-confirm-code"
                  value={confirmCode}
                  onChange={(event) => setConfirmCode(event.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={12}
                  placeholder="123456"
                  disabled={busy}
                  className={`${inputClass} h-11 max-w-xs text-center font-mono text-lg tracking-[0.35em]`}
                />
              </Field>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" loading={busy}>
                  {!busy ? <ShieldCheck className="h-4 w-4" aria-hidden="true" /> : null}
                  {busy ? "Confirming…" : "Confirm & enable MFA"}
                </Button>
                <Button variant="ghost" onClick={cancelEnrollment} disabled={busy}>
                  Cancel
                </Button>
              </div>
            </form>
          </div>
        </div>

        <p className="mt-5 text-xs leading-relaxed text-slate-500">
          Nothing changes until you confirm a valid code. If you leave this page before
          confirming, you can start enrollment again.
        </p>
      </section>
    );
  }

  /* ---------------------------------------------------------- idle / enabled */
  return (
    <section className="panel p-5 sm:p-6" aria-labelledby="mfa-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <span
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
              enabled
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-slate-700 bg-slate-800/60 text-slate-300"
            }`}
          >
            {enabled ? (
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            ) : (
              <Smartphone className="h-5 w-5" aria-hidden="true" />
            )}
          </span>
          <div>
            <h2 id="mfa-heading" className="text-base font-semibold text-slate-100">
              Two-factor authentication (TOTP)
            </h2>
            <p className="mt-0.5 max-w-2xl text-sm leading-relaxed text-slate-400">
              {enabled
                ? "Your account requires a time-based one-time code from your authenticator app each time you sign in."
                : "Protect your account with a time-based one-time code from an authenticator app in addition to your password."}
            </p>
          </div>
        </div>
        <Badge tone={enabled ? "success" : "warning"} dot>
          {enabled ? "Enabled" : "Disabled"}
        </Badge>
      </div>

      {error ? (
        <ErrorBanner
          className="mt-4"
          title="MFA request failed"
          message={error}
          onDismiss={() => setError(null)}
        />
      ) : null}

      {enabled ? (
        <div className="mt-5 rounded-xl border border-emerald-500/25 bg-emerald-950/20 px-4 py-3.5">
          <p className="flex items-center gap-2 text-sm font-medium text-emerald-100">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            MFA is active on this account
          </p>
          <p className="mt-1 text-xs leading-relaxed text-emerald-100/70">
            Backup codes are generated once at enrollment and cannot be viewed again. If you have
            lost your authenticator and backup codes, ask an administrator to help reset access.
          </p>
        </div>
      ) : (
        <div className="mt-5 rounded-xl border border-amber-500/25 bg-amber-950/20 px-4 py-3.5">
          <p className="flex items-center gap-2 text-sm font-medium text-amber-100">
            <KeyRound className="h-4 w-4 text-amber-300" aria-hidden="true" />
            Password-only sign-in is enabled
          </p>
          <p className="mt-1 text-xs leading-relaxed text-amber-100/70">
            Enrolling takes about a minute. You will scan a QR code, confirm one code and receive
            10 single-use backup codes.
          </p>
        </div>
      )}

      <div className="mt-5 flex flex-wrap items-center gap-2">
        {enabled ? (
          <Button variant="dangerOutline" onClick={() => setDisableOpen(true)}>
            <ShieldOff className="h-4 w-4" aria-hidden="true" />
            Disable MFA
          </Button>
        ) : (
          <Button onClick={() => void startEnrollment()} loading={busy}>
            {!busy ? <QrCode className="h-4 w-4" aria-hidden="true" /> : null}
            {busy ? "Starting enrollment…" : "Enable MFA"}
          </Button>
        )}
      </div>

      {disableOpen ? (
        <DisableMfaModal
          onClose={() => setDisableOpen(false)}
          onDisabled={handleDisabled}
        />
      ) : null}
    </section>
  );
}
