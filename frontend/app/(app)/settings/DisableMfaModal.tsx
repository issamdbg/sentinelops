"use client";

import { useState, type FormEvent } from "react";
import { Eye, EyeOff, ShieldOff } from "lucide-react";

import { Button } from "@/components/Button";
import { Field, FormError, inputClass } from "@/components/FormField";
import { Modal } from "@/components/Modal";
import { apiFetch, describeApiError } from "@/lib/api-client";
import type { MfaDisableResponse } from "@/lib/types";

export function DisableMfaModal({
  onClose,
  onDisabled,
}: {
  onClose: () => void;
  onDisabled: () => Promise<void> | void;
}) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    if (!password) {
      setError("Enter your account password to disable two-factor authentication.");
      return;
    }
    setSubmitting(true);
    try {
      await apiFetch<MfaDisableResponse>("/auth/mfa/disable", {
        method: "POST",
        body: { password },
      });
      setPassword("");
      await onDisabled();
    } catch (caught) {
      setError(describeApiError(caught));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Disable two-factor authentication"
      description="This weakens your account security. Confirm with your password to continue."
      size="sm"
      dismissible={!submitting}
      icon={<ShieldOff className="h-4 w-4 text-rose-300" aria-hidden="true" />}
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="disable-mfa-form"
            variant="danger"
            loading={submitting}
          >
            {submitting ? "Disabling…" : "Disable MFA"}
          </Button>
        </>
      }
    >
      <form id="disable-mfa-form" onSubmit={handleSubmit} className="space-y-4" noValidate>
        {error ? <FormError message={error} /> : null}
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/25 px-3 py-2.5 text-xs leading-relaxed text-amber-100">
          After disabling, signing in will only require your password. Existing backup codes will
          no longer be valid. An administrator can help you re-enroll if you change your mind.
        </div>
        <Field label="Account password" htmlFor="disable-mfa-password">
          <div className="relative">
            <input
              id="disable-mfa-password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
              data-autofocus
              placeholder="Enter your password"
              className={`${inputClass} pr-10`}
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
      </form>
    </Modal>
  );
}
