"use client";

import { useState, type FormEvent } from "react";
import { Bug } from "lucide-react";

import { Button } from "@/components/Button";
import { Field, FormError, inputClass, selectClass, textareaClass } from "@/components/FormField";
import { Modal } from "@/components/Modal";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { OWASP_CATEGORIES, SEVERITY_LABELS, SEVERITY_ORDER, parseCommaList } from "@/lib/format";
import type {
  AssetOption,
  FindingCreate,
  FindingRead,
  OwaspCategory,
  Severity,
} from "@/lib/types";

export function FindingFormModal({
  assets,
  onClose,
  onCreated,
}: {
  assets: AssetOption[];
  onClose: () => void;
  onCreated: (finding: FindingRead) => void;
}) {
  const [assetId, setAssetId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [cveId, setCveId] = useState("");
  const [cweIds, setCweIds] = useState("");
  const [cvssScore, setCvssScore] = useState("");
  const [cvssVector, setCvssVector] = useState("");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [owasp, setOwasp] = useState<"" | OwaspCategory>("");
  const [path, setPath] = useState("");
  const [scanner, setScanner] = useState("manual");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);

    if (!assetId) {
      setError("Select the asset this finding belongs to.");
      return;
    }
    if (!title.trim()) {
      setError("Enter a finding title.");
      return;
    }

    let parsedCvss: number | undefined;
    if (cvssScore.trim() !== "") {
      parsedCvss = Number(cvssScore);
      if (!Number.isFinite(parsedCvss) || parsedCvss < 0 || parsedCvss > 10) {
        setError("CVSS score must be a number between 0.0 and 10.0.");
        return;
      }
    }

    const payload: FindingCreate = {
      asset_id: assetId,
      title: title.trim(),
      description: description.trim(),
      cwe_ids: parseCommaList(cweIds),
      scanner: scanner.trim() || "manual",
    };
    if (cveId.trim()) payload.cve_id = cveId.trim().toUpperCase();
    if (parsedCvss !== undefined) payload.cvss_score = parsedCvss;
    if (cvssVector.trim()) payload.cvss_vector = cvssVector.trim();
    if (severity) payload.severity = severity;
    if (owasp) payload.owasp_category = owasp;
    if (path.trim()) payload.path = path.trim();

    setSubmitting(true);
    try {
      const created = await apiFetch<FindingRead>("/findings", {
        method: "POST",
        body: payload,
      });
      onCreated(created);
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
      title="Create finding"
      description="Register a finding manually. The backend resolves severity, maps OWASP when left on auto and computes the SLA from the effective severity."
      size="lg"
      dismissible={!submitting}
      icon={<Bug className="h-4 w-4" aria-hidden="true" />}
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="finding-create-form" loading={submitting}>
            {submitting ? "Creating…" : "Create finding"}
          </Button>
        </>
      }
    >
      <form id="finding-create-form" onSubmit={handleSubmit} className="space-y-5" noValidate>
        {error ? <FormError message={error} /> : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Asset" htmlFor="finding-asset">
            <select
              id="finding-asset"
              value={assetId}
              onChange={(event) => setAssetId(event.target.value)}
              className={selectClass}
              required
              data-autofocus
            >
              <option value="">Select an asset…</option>
              {assets.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                </option>
              ))}
            </select>
            {assets.length === 0 ? (
              <p className="mt-1.5 text-xs text-amber-300">
                No assets registered yet. Create an asset before adding findings.
              </p>
            ) : null}
          </Field>
          <Field label="Scanner / source" htmlFor="finding-scanner" optional>
            <input
              id="finding-scanner"
              value={scanner}
              onChange={(event) => setScanner(event.target.value)}
              maxLength={32}
              placeholder="manual"
              className={inputClass}
            />
          </Field>
        </div>

        <Field label="Title" htmlFor="finding-title">
          <input
            id="finding-title"
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            maxLength={300}
            required
            placeholder="e.g. SQL injection in login handler"
            className={inputClass}
          />
        </Field>

        <Field label="Description" htmlFor="finding-description" optional hint="Up to 5,000 characters. Plain text only.">
          <textarea
            id="finding-description"
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            maxLength={5000}
            rows={3}
            placeholder="What was observed, how to reproduce it and any remediation context…"
            className={textareaClass}
          />
        </Field>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <Field label="Severity" htmlFor="finding-severity" optional hint="Blank = auto.">
            <select
              id="finding-severity"
              value={severity}
              onChange={(event) => setSeverity(event.target.value as "" | Severity)}
              className={selectClass}
            >
              <option value="">Auto from CVSS</option>
              {SEVERITY_ORDER.map((item) => (
                <option key={item} value={item}>
                  {SEVERITY_LABELS[item]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="CVSS score" htmlFor="finding-cvss" optional hint="0.0 – 10.0">
            <input
              id="finding-cvss"
              type="number"
              min={0}
              max={10}
              step={0.1}
              value={cvssScore}
              onChange={(event) => setCvssScore(event.target.value)}
              placeholder="e.g. 8.8"
              className={inputClass}
            />
          </Field>
          <Field label="OWASP category" htmlFor="finding-owasp" optional hint="Blank = auto-classify.">
            <select
              id="finding-owasp"
              value={owasp}
              onChange={(event) => setOwasp(event.target.value as "" | OwaspCategory)}
              className={selectClass}
            >
              <option value="">Auto-classify</option>
              {OWASP_CATEGORIES.map((category) => (
                <option key={category.code} value={category.code}>
                  {category.code} · {category.short}
                </option>
              ))}
            </select>
          </Field>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="CVE ID" htmlFor="finding-cve" optional hint="Format: CVE-YYYY-NNNNN">
            <input
              id="finding-cve"
              value={cveId}
              onChange={(event) => setCveId(event.target.value)}
              maxLength={32}
              placeholder="CVE-2026-12345"
              className={`${inputClass} font-mono uppercase placeholder:font-sans placeholder:normal-case`}
            />
          </Field>
          <Field label="CWE IDs" htmlFor="finding-cwe" optional hint="Comma-separated, e.g. CWE-89, CWE-79.">
            <input
              id="finding-cwe"
              value={cweIds}
              onChange={(event) => setCweIds(event.target.value)}
              placeholder="CWE-89, CWE-79"
              className={inputClass}
            />
          </Field>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="CVSS vector" htmlFor="finding-vector" optional>
            <input
              id="finding-vector"
              value={cvssVector}
              onChange={(event) => setCvssVector(event.target.value)}
              maxLength={255}
              placeholder="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
              className={`${inputClass} font-mono text-xs`}
            />
          </Field>
          <Field label="Path / location" htmlFor="finding-path" optional>
            <input
              id="finding-path"
              value={path}
              onChange={(event) => setPath(event.target.value)}
              maxLength={512}
              placeholder="/api/v1/auth/login"
              className={`${inputClass} font-mono text-xs`}
            />
          </Field>
        </div>
      </form>
    </Modal>
  );
}
