"use client";

import { useState, type FormEvent } from "react";
import { Server } from "lucide-react";

import { Button } from "@/components/Button";
import { Field, FormError, inputClass, selectClass } from "@/components/FormField";
import { Modal } from "@/components/Modal";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { parseCommaList } from "@/lib/format";
import type {
  AssetCreate,
  AssetRead,
  AssetUpdate,
  Criticality,
  User,
} from "@/lib/types";

const CRITICALITIES: Criticality[] = ["low", "medium", "high", "critical"];
const CRITICALITY_LABEL: Record<Criticality, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export function AssetFormModal({
  asset,
  users,
  canAssignOwner,
  onClose,
  onSaved,
}: {
  asset?: AssetRead;
  users: User[];
  canAssignOwner: boolean;
  onClose: () => void;
  onSaved: (asset: AssetRead, mode: "create" | "edit") => void;
}) {
  const isEdit = Boolean(asset);
  const [hostname, setHostname] = useState(asset?.hostname ?? "");
  const [ip, setIp] = useState(asset?.ip ?? "");
  const [os, setOs] = useState(asset?.os ?? "");
  const [criticality, setCriticality] = useState<Criticality>(
    asset?.criticality ?? "medium",
  );
  const [tags, setTags] = useState((asset?.tags ?? []).join(", "));
  const [ownerId, setOwnerId] = useState(asset?.owner_id ?? "");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);

    const cleanHostname = hostname.trim();
    const cleanIp = ip.trim();
    if (!cleanHostname) {
      setError("Hostname is required.");
      return;
    }
    if (!cleanIp) {
      setError("IP address is required.");
      return;
    }
    const parsedTags = parseCommaList(tags).map((tag) => tag.toLowerCase());
    const uniqueTags = Array.from(new Set(parsedTags));
    if (uniqueTags.length > 20) {
      setError("Use at most 20 tags.");
      return;
    }
    if (uniqueTags.some((tag) => tag.length > 32)) {
      setError("Each tag must be 32 characters or fewer.");
      return;
    }

    setSubmitting(true);
    try {
      let saved: AssetRead;
      if (asset) {
        const payload: AssetUpdate = {
          hostname: cleanHostname,
          ip: cleanIp,
          os: os.trim() || "unknown",
          criticality,
          tags: uniqueTags,
        };
        if (canAssignOwner) payload.owner_id = ownerId || null;
        saved = await apiFetch<AssetRead>(`/assets/${asset.id}`, {
          method: "PATCH",
          body: payload,
        });
      } else {
        const payload: AssetCreate = {
          hostname: cleanHostname,
          ip: cleanIp,
          os: os.trim() || "unknown",
          criticality,
          tags: uniqueTags,
        };
        if (canAssignOwner && ownerId) payload.owner_id = ownerId;
        saved = await apiFetch<AssetRead>("/assets", {
          method: "POST",
          body: payload,
        });
      }
      onSaved(saved, asset ? "edit" : "create");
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
      title={isEdit ? "Edit asset" : "Register asset"}
      description={
        isEdit
          ? "Update inventory attributes. Changes are diffed into the audit trail by the API."
          : "Add an internal asset to the inventory so findings and alerts can be linked to it."
      }
      size="lg"
      dismissible={!submitting}
      icon={<Server className="h-4 w-4" aria-hidden="true" />}
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="asset-form" loading={submitting}>
            {submitting
              ? isEdit
                ? "Saving…"
                : "Registering…"
              : isEdit
                ? "Save changes"
                : "Register asset"}
          </Button>
        </>
      }
    >
      <form id="asset-form" onSubmit={handleSubmit} className="space-y-5" noValidate>
        {error ? <FormError message={error} /> : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Hostname" htmlFor="asset-hostname" hint="Letters, digits, dots and hyphens; stored lowercase.">
            <input
              id="asset-hostname"
              value={hostname}
              onChange={(event) => setHostname(event.target.value)}
              maxLength={255}
              required
              data-autofocus
              autoComplete="off"
              spellCheck={false}
              placeholder="web-prod-01.internal"
              className={`${inputClass} font-mono`}
            />
          </Field>
          <Field
            label="IP address"
            htmlFor="asset-ip"
            hint="Private (RFC 1918), loopback, link-local or unique-local only."
          >
            <input
              id="asset-ip"
              value={ip}
              onChange={(event) => setIp(event.target.value)}
              required
              autoComplete="off"
              spellCheck={false}
              placeholder="10.0.14.22"
              className={`${inputClass} font-mono`}
            />
          </Field>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Operating system" htmlFor="asset-os" optional hint="Defaults to “unknown” when left blank.">
            <input
              id="asset-os"
              value={os}
              onChange={(event) => setOs(event.target.value)}
              maxLength={120}
              placeholder="Ubuntu 24.04 LTS"
              className={inputClass}
            />
          </Field>
          <Field label="Criticality" htmlFor="asset-criticality" hint="Drives prioritisation and top-risk scoring.">
            <select
              id="asset-criticality"
              value={criticality}
              onChange={(event) => setCriticality(event.target.value as Criticality)}
              className={selectClass}
            >
              {CRITICALITIES.map((item) => (
                <option key={item} value={item}>
                  {CRITICALITY_LABEL[item]}
                </option>
              ))}
            </select>
          </Field>
        </div>

        <Field
          label="Tags"
          htmlFor="asset-tags"
          optional
          hint="Comma-separated, e.g. production, pci, internet-facing. Lowercase, up to 20 tags of 32 characters."
        >
          <input
            id="asset-tags"
            value={tags}
            onChange={(event) => setTags(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            placeholder="production, pci, internet-facing"
            className={inputClass}
          />
        </Field>

        {canAssignOwner ? (
          <Field
            label="Owner"
            htmlFor="asset-owner"
            optional
            hint={
              users.length === 0
                ? "No users could be loaded. Leave unassigned or retry after closing."
                : "Assign an accountable user. Only administrators can change ownership."
            }
          >
            <select
              id="asset-owner"
              value={ownerId}
              onChange={(event) => setOwnerId(event.target.value)}
              className={selectClass}
            >
              <option value="">Unassigned</option>
              {users.map((user) => (
                <option key={user.id} value={user.id}>
                  {user.full_name ? `${user.full_name} · ${user.email}` : user.email}
                  {user.is_active ? "" : " (inactive)"}
                </option>
              ))}
            </select>
          </Field>
        ) : (
          <p className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5 text-xs leading-relaxed text-slate-400">
            Asset ownership can only be assigned or changed by an administrator. Other asset
            attributes remain editable.
          </p>
        )}
      </form>
    </Modal>
  );
}
