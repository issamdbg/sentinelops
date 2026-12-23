"use client";

import { useRef, useState, type ChangeEvent } from "react";
import { CheckCircle2, FileJson, Upload, UploadCloud } from "lucide-react";

import { Badge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { FormError } from "@/components/FormField";
import { Modal } from "@/components/Modal";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { formatDateTime, formatNumber } from "@/lib/format";
import type { ImportScanner, ImportSummary } from "@/lib/types";

const MAX_BYTES = 5 * 1024 * 1024;

const SCANNERS: Array<{
  id: ImportScanner;
  label: string;
  blurb: string;
  shape: string;
}> = [
  {
    id: "trivy",
    label: "Trivy JSON",
    blurb: "Container or filesystem vulnerability report.",
    shape: 'Object with a "Results" list. Asset hostname comes from "ArtifactName" (or an "asset_hostname" override); scan date from "CreatedAt".',
  },
  {
    id: "zap",
    label: "ZAP JSON",
    blurb: "OWASP ZAP traditional JSON report.",
    shape: 'Object with a "site" list. Hostname is derived from each site\'s "@name" (or an "asset_hostname" override); scan date from "@generated".',
  },
  {
    id: "generic",
    label: "Generic JSON",
    blurb: "Normalised findings from any other tool.",
    shape: '{ "scan_date"?, "asset_hostname"?, "findings": [{ "title", "asset_hostname"?, "cve"?, "cvss"?, "severity"?, "cwe"?, "owasp"?, "path"?, "description"? }] }.',
  },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function ImportModal({
  onClose,
  onImported,
}: {
  onClose: () => void;
  onImported: (summary: ImportSummary) => void;
}) {
  const [scanner, setScanner] = useState<ImportScanner>("trivy");
  const [file, setFile] = useState<File | null>(null);
  const [parsed, setParsed] = useState<unknown>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const meta = SCANNERS.find((item) => item.id === scanner) ?? SCANNERS[0];

  const resetFile = () => {
    setFile(null);
    setParsed(null);
    setFileError(null);
    setServerError(null);
    if (inputRef.current) inputRef.current.value = "";
  };

  const selectScanner = (next: ImportScanner) => {
    if (submitting || next === scanner) return;
    setScanner(next);
    resetFile();
  };

  const readFile = async (candidate: File) => {
    setFileError(null);
    setServerError(null);
    setParsed(null);
    if (candidate.size > MAX_BYTES) {
      setFile(null);
      setFileError(
        `“${candidate.name}” is ${formatBytes(candidate.size)}, above the 5 MiB API request limit. Split or trim the report and try again.`,
      );
      return;
    }
    let text: string;
    try {
      text = await candidate.text();
    } catch {
      setFile(null);
      setFileError("Could not read that file. Choose it again or copy it to a local folder first.");
      return;
    }
    try {
      const json = JSON.parse(text) as unknown;
      if (json === null || typeof json !== "object" || Array.isArray(json)) {
        setFile(null);
        setFileError("The report must be a JSON object (not an array or primitive value).");
        return;
      }
      setFile(candidate);
      setParsed(json);
    } catch (caught) {
      setFile(null);
      const detail = caught instanceof Error ? caught.message : "parse error";
      setFileError(`“${candidate.name}” is not valid JSON: ${detail}`);
    }
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0];
    if (selected) void readFile(selected);
  };

  const handleDrop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    if (submitting) return;
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) void readFile(dropped);
  };

  const handleImport = async () => {
    if (submitting) return;
    setServerError(null);
    if (!file || parsed === null) {
      setFileError("Choose a JSON report file first.");
      return;
    }
    setSubmitting(true);
    try {
      const result = await apiFetch<ImportSummary>(`/imports/${scanner}`, {
        method: "POST",
        body: parsed,
      });
      setSummary(result);
      onImported(result);
    } catch (caught) {
      setServerError(describeApiError(caught));
    } finally {
      setSubmitting(false);
    }
  };

  const importAnother = () => {
    setSummary(null);
    resetFile();
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={summary ? "Import complete" : "Import scanner report"}
      description={
        summary
          ? "The report was processed. Findings were created or refreshed in the inventory."
          : "Upload a JSON report and post it to the matching ingestion endpoint. Only registered asset hostnames are accepted; unknown hosts are rejected with a 422 response."
      }
      size="lg"
      dismissible={!submitting}
      icon={<UploadCloud className="h-4 w-4" aria-hidden="true" />}
      footer={
        summary ? (
          <>
            <Button variant="outline" onClick={importAnother}>
              Import another
            </Button>
            <Button onClick={onClose}>Done</Button>
          </>
        ) : (
          <>
            <Button variant="outline" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button
              onClick={() => void handleImport()}
              loading={submitting}
              disabled={!file || parsed === null}
            >
              {!submitting ? <Upload className="h-4 w-4" aria-hidden="true" /> : null}
              {submitting ? "Importing…" : `Import ${scanner} report`}
            </Button>
          </>
        )
      }
    >
      {summary ? (
        <div className="space-y-5">
          <div className="flex items-start gap-3 rounded-xl border border-emerald-500/30 bg-emerald-950/25 px-4 py-3">
            <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-emerald-100">
                {summary.scanner.toUpperCase()} report processed
              </p>
              <p className="mt-0.5 text-xs text-emerald-200/80">
                Scan date {formatDateTime(summary.scan_date)}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Processed
              </p>
              <p className="mt-1 text-2xl font-semibold text-slate-50">
                {formatNumber(summary.total_processed)}
              </p>
            </div>
            <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300/80">
                Created
              </p>
              <p className="mt-1 text-2xl font-semibold text-emerald-200">
                {formatNumber(summary.created)}
              </p>
            </div>
            <div className="rounded-xl border border-indigo-500/25 bg-indigo-500/[0.06] p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-300/80">
                Updated
              </p>
              <p className="mt-1 text-2xl font-semibold text-indigo-200">
                {formatNumber(summary.updated)}
              </p>
            </div>
          </div>

          {summary.findings.length > 0 ? (
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Touched findings
              </p>
              <ul className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
                {summary.findings.slice(0, 50).map((finding, index) => (
                  <li
                    key={`${finding.id}-${index}`}
                    className="flex items-center gap-2.5 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                  >
                    <Badge tone="neutral" className="shrink-0 font-mono uppercase">
                      {finding.severity}
                    </Badge>
                    <span className="min-w-0 flex-1 truncate text-slate-200" title={finding.title}>
                      {finding.title}
                    </span>
                    <span className="shrink-0 font-mono text-slate-500">
                      {finding.asset_hostname ?? "—"}
                    </span>
                  </li>
                ))}
              </ul>
              {summary.findings.length > 50 ? (
                <p className="mt-2 text-xs text-slate-500">
                  Showing the first 50 of {formatNumber(summary.findings.length)} touched findings.
                </p>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : (
        <div className="space-y-5">
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Scanner format
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3" role="tablist" aria-label="Scanner format">
              {SCANNERS.map((item) => {
                const active = item.id === scanner;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => selectScanner(item.id)}
                    disabled={submitting}
                    className={`rounded-xl border px-3.5 py-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 disabled:opacity-60 ${
                      active
                        ? "border-indigo-500/50 bg-indigo-500/10"
                        : "border-slate-800 bg-slate-950/40 hover:border-slate-700 hover:bg-slate-900/60"
                    }`}
                  >
                    <span
                      className={`block text-sm font-semibold ${
                        active ? "text-indigo-100" : "text-slate-200"
                      }`}
                    >
                      {item.label}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-slate-400">
                      {item.blurb}
                    </span>
                  </button>
                );
              })}
            </div>
            <p className="mt-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5 text-xs leading-relaxed text-slate-400">
              <span className="font-semibold text-slate-300">Expected shape:</span> {meta.shape}
            </p>
          </div>

          {serverError ? <FormError message={serverError} /> : null}

          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Report file
            </p>
            <div
              onDragOver={(event) => {
                event.preventDefault();
                if (!submitting) setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={handleDrop}
              className={`rounded-xl border border-dashed px-5 py-7 text-center transition-colors ${
                dragging
                  ? "border-indigo-400 bg-indigo-500/10"
                  : file
                    ? "border-emerald-500/40 bg-emerald-950/15"
                    : "border-slate-700 bg-slate-950/40"
              }`}
            >
              <input
                ref={inputRef}
                id="import-file"
                type="file"
                accept=".json,application/json"
                onChange={handleFileChange}
                disabled={submitting}
                className="sr-only"
              />
              <FileJson
                className={`mx-auto h-8 w-8 ${file ? "text-emerald-400" : "text-slate-500"}`}
                aria-hidden="true"
              />
              {file ? (
                <div className="mt-3">
                  <p className="break-all text-sm font-medium text-slate-100">{file.name}</p>
                  <p className="mt-1 text-xs text-emerald-300">
                    {formatBytes(file.size)} · valid JSON · ready to import
                  </p>
                </div>
              ) : (
                <p className="mt-3 text-sm text-slate-300">
                  Drag and drop a JSON report here, or choose a file.
                </p>
              )}
              <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                <label
                  htmlFor="import-file"
                  className={`inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 text-xs font-medium text-slate-100 transition-colors hover:border-slate-600 hover:bg-slate-700/80 focus-within:ring-2 focus-within:ring-indigo-400/80 ${
                    submitting ? "pointer-events-none opacity-50" : ""
                  }`}
                >
                  <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                  {file ? "Choose another file" : "Choose JSON file"}
                </label>
                {file ? (
                  <Button variant="ghost" size="sm" onClick={resetFile} disabled={submitting}>
                    Remove
                  </Button>
                ) : null}
              </div>
              <p className="mt-3 text-[11px] text-slate-500">
                JSON only · maximum {formatBytes(MAX_BYTES)} (API request limit)
              </p>
            </div>
            {fileError ? (
              <p
                role="alert"
                className="mt-3 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-sm text-rose-200"
              >
                {fileError}
              </p>
            ) : null}
          </div>
        </div>
      )}
    </Modal>
  );
}
