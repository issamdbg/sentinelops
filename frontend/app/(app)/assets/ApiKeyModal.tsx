"use client";

import { useEffect, useRef, useState } from "react";
import { Check, Copy, KeyRound, ShieldAlert } from "lucide-react";

import { Button } from "@/components/Button";
import { Modal } from "@/components/Modal";
import { copyToClipboard } from "@/lib/clipboard";
import { formatDateTime } from "@/lib/format";
import type { AssetApiKeyResponse, AssetRead } from "@/lib/types";

export function ApiKeyModal({
  asset,
  keyData,
  onClose,
}: {
  asset: AssetRead;
  keyData: AssetApiKeyResponse;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    const ok = await copyToClipboard(keyData.api_key);
    setCopied(ok ? "copied" : "failed");
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setCopied("idle"), 2500);
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Asset API key"
      description={`A new ingestion key was issued for ${asset.hostname}.`}
      size="lg"
      icon={<KeyRound className="h-4 w-4" aria-hidden="true" />}
      footer={
        <Button onClick={onClose}>
          {copied === "copied" ? "Done — I stored the key" : "I have stored this key"}
        </Button>
      }
    >
      <div className="space-y-5">
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-950/25 px-4 py-3 text-sm text-amber-100"
        >
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" />
          <div className="min-w-0">
            <p className="font-semibold text-amber-100">Copy this key now — it is shown only once</p>
            <p className="mt-1 text-xs leading-relaxed text-amber-100/80">
              The backend stores only a hash. Once you close this dialog the full key cannot be
              retrieved again; if you lose it, rotate the key to generate a new one. Any previous
              key for this asset is no longer valid.
            </p>
          </div>
        </div>

        <div>
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Full API key
          </p>
          <div className="flex flex-col gap-2 rounded-xl border border-slate-700/80 bg-slate-950/80 p-3 sm:flex-row sm:items-center">
            <code
              aria-label="New asset API key"
              className="min-w-0 flex-1 select-all break-all font-mono text-sm leading-relaxed text-cyan-200"
            >
              {keyData.api_key}
            </code>
            <Button
              variant={copied === "copied" ? "secondary" : "primary"}
              size="sm"
              onClick={() => void handleCopy()}
              className="shrink-0 self-start sm:self-auto"
            >
              {copied === "copied" ? (
                <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {copied === "copied" ? "Copied" : "Copy key"}
            </Button>
          </div>
          {copied === "failed" ? (
            <p role="alert" className="mt-2 text-xs text-rose-300">
              Clipboard access was blocked. Select the key above and copy it manually before
              closing this dialog.
            </p>
          ) : null}
        </div>

        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded-xl border border-slate-800 bg-slate-950/40 p-4 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Asset
            </dt>
            <dd className="mt-1 font-mono text-slate-200">{asset.hostname}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Key prefix
            </dt>
            <dd className="mt-1 font-mono text-slate-200">{keyData.prefix}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Issued at
            </dt>
            <dd className="mt-1 text-slate-300">{formatDateTime(keyData.created_at)}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Usage
            </dt>
            <dd className="mt-1 text-xs leading-relaxed text-slate-400">
              Send as the <code className="font-mono text-slate-300">X-Asset-Key</code> header when
              ingesting logs for this asset.
            </dd>
          </div>
        </dl>
        {keyData.message ? (
          <p className="text-xs leading-relaxed text-slate-500">{keyData.message}</p>
        ) : null}
      </div>
    </Modal>
  );
}
