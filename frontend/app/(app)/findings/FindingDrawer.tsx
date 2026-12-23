"use client";

import Link from "next/link";
import {
  ArrowRight,
  CalendarClock,
  ExternalLink,
  FileCode2,
  Fingerprint,
  History,
  ScanLine,
  ShieldAlert,
  Tag,
  Trash2,
} from "lucide-react";
import type { ReactNode } from "react";

import { Badge, OverdueBadge, SeverityBadge, StateBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { Drawer } from "@/components/Drawer";
import {
  FINDING_STATES,
  STATE_LABELS,
  TRANSITION_TONE,
  formatCvss,
  formatDateTime,
  formatRelativeTime,
  formatTimeUntil,
  nextStates,
  owaspFullLabel,
} from "@/lib/format";
import type { FindingRead, FindingState } from "@/lib/types";

function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{label}</dt>
      <dd className="mt-1 break-words text-sm text-slate-200">{children}</dd>
    </div>
  );
}

function SectionTitle({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
      <span className="text-indigo-300" aria-hidden="true">
        {icon}
      </span>
      {children}
    </h3>
  );
}

export function FindingDrawer({
  finding,
  canManage,
  canDelete,
  transitioningTo,
  onClose,
  onTransition,
  onRequestDelete,
}: {
  finding: FindingRead | null;
  canManage: boolean;
  canDelete: boolean;
  transitioningTo: FindingState | null;
  onClose: () => void;
  onTransition: (finding: FindingRead, next: FindingState) => void;
  onRequestDelete: (finding: FindingRead) => void;
}) {
  const allowed = finding && canManage ? nextStates(finding.state) : [];
  const allStates = finding
    ? Array.from(new Set<FindingState>([...FINDING_STATES, finding.state]))
    : [];

  return (
    <Drawer
      open={Boolean(finding)}
      onClose={onClose}
      title={finding?.title ?? "Finding detail"}
      subtitle={
        finding
          ? `Finding ${finding.id} · ${finding.scanner} · fingerprinted`
          : undefined
      }
      headerSlot={
        finding ? (
          <>
            <SeverityBadge severity={finding.severity} />
            <StateBadge state={finding.state} />
            {finding.is_overdue ? <OverdueBadge /> : null}
            {finding.owasp_category ? (
              <Badge tone="accent" title={owaspFullLabel(finding.owasp_category)}>
                {finding.owasp_category}
              </Badge>
            ) : null}
          </>
        ) : null
      }
      footer={
        finding ? (
          <div className="flex w-full flex-wrap items-center justify-between gap-3">
            <div>
              {canDelete ? (
                <Button
                  variant="dangerOutline"
                  size="sm"
                  onClick={() => onRequestDelete(finding)}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Delete finding
                </Button>
              ) : null}
            </div>
            {canManage && allowed.length > 0 ? (
              <div className="flex flex-wrap items-center justify-end gap-2">
                <span className="text-xs font-medium text-slate-400">Transition to</span>
                {allowed.map((target) => (
                  <Button
                    key={target}
                    size="sm"
                    variant={target === "open" ? "outline" : "secondary"}
                    loading={transitioningTo === target}
                    disabled={transitioningTo !== null && transitioningTo !== target}
                    onClick={() => onTransition(finding, target)}
                    aria-label={`Move finding to ${STATE_LABELS[target]}`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        TRANSITION_TONE[target] === "success"
                          ? "bg-emerald-400"
                          : TRANSITION_TONE[target] === "accent"
                            ? "bg-indigo-400"
                            : TRANSITION_TONE[target] === "warning"
                              ? "bg-amber-400"
                              : TRANSITION_TONE[target] === "info"
                                ? "bg-sky-400"
                                : "bg-slate-400"
                      }`}
                      aria-hidden="true"
                    />
                    {STATE_LABELS[target]}
                    <ArrowRight className="h-3 w-3" aria-hidden="true" />
                  </Button>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                {canManage
                  ? "No further state transitions are available."
                  : "Read-only role · state transitions require analyst or admin."}
              </p>
            )}
          </div>
        ) : null
      }
    >
      {finding ? (
        <div className="space-y-7">
          {/* Summary strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                CVSS score
              </p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-50">
                {formatCvss(finding.cvss_score)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Severity
              </p>
              <div className="mt-2">
                <SeverityBadge severity={finding.severity} />
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                SLA due
              </p>
              <p
                className={`mt-1.5 text-sm font-semibold ${
                  finding.is_overdue ? "text-rose-300" : "text-slate-100"
                }`}
                title={formatDateTime(finding.sla_due_at)}
              >
                {finding.sla_due_at ? formatTimeUntil(finding.sla_due_at) : "No SLA"}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Asset
              </p>
              {finding.asset_hostname ? (
                <Link
                  href={`/assets?search=${encodeURIComponent(finding.asset_hostname)}`}
                  className="mt-1.5 inline-flex items-center gap-1 rounded text-sm font-medium text-cyan-300 underline-offset-2 hover:text-cyan-200 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                >
                  <span className="truncate">{finding.asset_hostname}</span>
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                </Link>
              ) : (
                <p className="mt-1.5 text-sm text-slate-500">Unassigned</p>
              )}
            </div>
          </div>

          <section>
            <SectionTitle icon={<FileCode2 className="h-3.5 w-3.5" />}>Description</SectionTitle>
            <p className="mt-2 whitespace-pre-wrap break-words rounded-xl border border-slate-800 bg-slate-950/50 p-4 text-sm leading-relaxed text-slate-300">
              {finding.description || "No description was provided for this finding."}
            </p>
          </section>

          <section>
            <SectionTitle icon={<Tag className="h-3.5 w-3.5" />}>Classification</SectionTitle>
            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-4 rounded-xl border border-slate-800 bg-slate-950/40 p-4 sm:grid-cols-2">
              <DetailRow label="CVE ID">
                {finding.cve_id ? (
                  <span className="font-mono text-amber-200">{finding.cve_id}</span>
                ) : (
                  <span className="text-slate-500">None</span>
                )}
              </DetailRow>
              <DetailRow label="CWE IDs">
                {finding.cwe_ids.length > 0 ? (
                  <span className="flex flex-wrap gap-1.5">
                    {finding.cwe_ids.map((cwe) => (
                      <span
                        key={cwe}
                        className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-xs text-slate-300"
                      >
                        {cwe}
                      </span>
                    ))}
                  </span>
                ) : (
                  <span className="text-slate-500">None</span>
                )}
              </DetailRow>
              <DetailRow label="OWASP Top 10:2025">
                {owaspFullLabel(finding.owasp_category)}
                {finding.owasp_label && finding.owasp_label !== owaspFullLabel(finding.owasp_category) ? (
                  <span className="mt-0.5 block text-xs text-slate-400">{finding.owasp_label}</span>
                ) : null}
              </DetailRow>
              <DetailRow label="CVSS vector">
                {finding.cvss_vector ? (
                  <code className="break-all rounded bg-slate-900 px-1.5 py-0.5 font-mono text-xs text-slate-200">
                    {finding.cvss_vector}
                  </code>
                ) : (
                  <span className="text-slate-500">Not provided</span>
                )}
              </DetailRow>
            </dl>
          </section>

          <section>
            <SectionTitle icon={<ScanLine className="h-3.5 w-3.5" />}>Location &amp; source</SectionTitle>
            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-4 rounded-xl border border-slate-800 bg-slate-950/40 p-4 sm:grid-cols-2">
              <DetailRow label="Path">
                {finding.path ? (
                  <code className="break-all font-mono text-xs text-slate-200">{finding.path}</code>
                ) : (
                  <span className="text-slate-500">Not specified</span>
                )}
              </DetailRow>
              <DetailRow label="Scanner">{finding.scanner || "manual"}</DetailRow>
              <DetailRow label="Fingerprint">
                <code className="break-all font-mono text-xs text-slate-400">
                  {finding.fingerprint}
                </code>
              </DetailRow>
              <DetailRow label="Finding ID">
                <code className="break-all font-mono text-xs text-slate-400">{finding.id}</code>
              </DetailRow>
            </dl>
          </section>

          <section>
            <SectionTitle icon={<History className="h-3.5 w-3.5" />}>Lifecycle</SectionTitle>
            <ol className="mt-3 space-y-2 rounded-xl border border-slate-800 bg-slate-950/40 p-4">
              {allStates.map((state) => {
                const currentIndex = FINDING_STATES.indexOf(finding.state);
                const index = FINDING_STATES.indexOf(state);
                const isCurrent = state === finding.state;
                const isPast =
                  state !== "accepted_risk" &&
                  state !== "mitigated" &&
                  index >= 0 &&
                  currentIndex >= 0 &&
                  index < currentIndex;
                return (
                  <li key={state} className="flex items-center gap-2.5 text-sm">
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full ${
                        isCurrent
                          ? "bg-indigo-400 ring-4 ring-indigo-500/20"
                          : isPast
                            ? "bg-emerald-400/80"
                            : "bg-slate-700"
                      }`}
                      aria-hidden="true"
                    />
                    <span
                      className={
                        isCurrent
                          ? "font-semibold text-slate-100"
                          : isPast
                            ? "text-slate-300"
                            : "text-slate-500"
                      }
                    >
                      {STATE_LABELS[state]}
                    </span>
                    {isCurrent ? (
                      <span className="rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-indigo-300">
                        Current
                      </span>
                    ) : null}
                  </li>
                );
              })}
            </ol>
            {finding.mitigated_at ? (
              <p className="mt-2 flex items-center gap-1.5 text-xs text-emerald-300">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                Mitigated {formatDateTime(finding.mitigated_at)} ({formatRelativeTime(finding.mitigated_at)})
              </p>
            ) : null}
          </section>

          <section>
            <SectionTitle icon={<CalendarClock className="h-3.5 w-3.5" />}>Timeline</SectionTitle>
            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-4 rounded-xl border border-slate-800 bg-slate-950/40 p-4 sm:grid-cols-2">
              <DetailRow label="First seen">{formatDateTime(finding.first_seen)}</DetailRow>
              <DetailRow label="Last seen">{formatDateTime(finding.last_seen)}</DetailRow>
              <DetailRow label="SLA due">
                <span className={finding.is_overdue ? "text-rose-300" : ""}>
                  {finding.sla_due_at ? formatDateTime(finding.sla_due_at) : "No SLA for info findings"}
                </span>
                {finding.sla_due_at ? (
                  <span className="mt-0.5 block text-xs text-slate-400">
                    {formatTimeUntil(finding.sla_due_at)}
                  </span>
                ) : null}
              </DetailRow>
              <DetailRow label="Created / updated">
                {formatDateTime(finding.created_at)}
                <span className="mt-0.5 block text-xs text-slate-400">
                  Updated {formatDateTime(finding.updated_at)}
                </span>
              </DetailRow>
            </dl>
            <p className="mt-2 flex items-center gap-1.5 text-[11px] text-slate-500">
              <Fingerprint className="h-3.5 w-3.5" aria-hidden="true" />
              SLA policy: critical 7d · high 30d · medium 90d · low 180d · info none
            </p>
          </section>
        </div>
      ) : null}
    </Drawer>
  );
}
