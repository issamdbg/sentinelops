"use client";

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  FileClock,
  FilterX,
  Hash,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { Badge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { AccessDenied, EmptyState, ErrorBanner } from "@/components/Feedback";
import { inputClass } from "@/components/FormField";
import { PageHeader } from "@/components/PageHeader";
import { Pagination } from "@/components/Pagination";
import { TableSkeleton } from "@/components/Skeleton";
import { TBody, TD, TH, THead, TR, Table } from "@/components/Table";
import { useToast } from "@/components/Toast";
import {
  ApiError,
  apiFetch,
  describeApiError,
  downloadFile,
  type QueryParams,
} from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { formatDateTime, formatNumber, formatRelativeTime, shortHash } from "@/lib/format";
import { canViewAudit } from "@/lib/roles";
import type { AuditRead, AuditVerifyResponse, Page } from "@/lib/types";

const PAGE_SIZE = 25;

const KNOWN_ACTIONS = [
  "alert.acknowledge",
  "asset.api_key_revoke",
  "asset.api_key_rotate",
  "asset.create",
  "asset.soft_delete",
  "asset.update",
  "auth.bootstrap",
  "auth.login",
  "auth.login_failed",
  "auth.login_rate_limited",
  "auth.logout_all",
  "auth.mfa_disabled",
  "auth.mfa_enabled",
  "auth.mfa_failed",
  "auth.refresh",
  "auth.refresh_reuse_detected",
  "finding.create",
  "finding.delete",
  "finding.state_change",
  "import.create",
  "logs.ingest",
  "logs.ingest_denied",
  "user.create",
  "user.update",
];

const KNOWN_ENTITY_TYPES = ["alert", "asset", "finding", "import", "session", "user"];

function useDebouncedValue<T>(value: T, delay = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

function FilterLabel({ htmlFor, children }: { htmlFor: string; children: string }) {
  return (
    <label
      htmlFor={htmlFor}
      className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400"
    >
      {children}
    </label>
  );
}

function AuditView() {
  const { toast } = useToast();

  // Filters
  const [searchInput, setSearchInput] = useState("");
  const [actionInput, setActionInput] = useState("");
  const [entityTypeInput, setEntityTypeInput] = useState("");
  const debouncedSearch = useDebouncedValue(searchInput, 300);
  const debouncedAction = useDebouncedValue(actionInput, 300);
  const debouncedEntityType = useDebouncedValue(entityTypeInput, 300);
  const [page, setPage] = useState(1);
  const [reloadKey, setReloadKey] = useState(0);

  // Data. `loadedKey` records which request the state reflects so `loading`
  // and `error` are derived during render rather than reset inside effects.
  const [data, setData] = useState<Page<AuditRead> | null>(null);
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  // Verification & export
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const filters = useMemo<QueryParams>(
    () => ({
      search: debouncedSearch.trim() || undefined,
      action: debouncedAction.trim() || undefined,
      entity_type: debouncedEntityType.trim() || undefined,
    }),
    [debouncedSearch, debouncedAction, debouncedEntityType],
  );

  const requestKey = useMemo(
    () => JSON.stringify({ filters, page, reloadKey }),
    [filters, page, reloadKey],
  );
  const loading = loadedKey !== requestKey;
  const error = failure?.key === requestKey ? failure.message : null;

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    apiFetch<Page<AuditRead>>("/audit", {
      query: { ...filters, page, page_size: PAGE_SIZE },
      signal: controller.signal,
    })
      .then((response) => {
        if (!active) return;
        setData(response);
        setForbidden(false);
        setFailure(null);
        setLoadedKey(requestKey);
        if (response.pages >= 1 && page > response.pages) {
          setPage(response.pages);
        }
      })
      .catch((caught: unknown) => {
        if (!active || controller.signal.aborted) return;
        setLoadedKey(requestKey);
        if (caught instanceof ApiError && caught.status === 403) {
          setForbidden(true);
          return;
        }
        setFailure({ key: requestKey, message: describeApiError(caught) });
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [filters, page, requestKey]);

  const reload = useCallback(() => setReloadKey((current) => current + 1), []);

  const hasFilters = Boolean(searchInput.trim() || actionInput.trim() || entityTypeInput.trim());

  const clearFilters = () => {
    setSearchInput("");
    setActionInput("");
    setEntityTypeInput("");
    setPage(1);
  };

  const handleVerify = async () => {
    if (verifying) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await apiFetch<AuditVerifyResponse>("/audit/verify");
      setVerifyResult(result);
    } catch (caught) {
      setVerifyResult(null);
      setVerifyError(describeApiError(caught));
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      await downloadFile("/audit/export.csv", {
        query: {
          search: searchInput.trim() || undefined,
          action: actionInput.trim() || undefined,
          entity_type: entityTypeInput.trim() || undefined,
        },
        filename: "sentinelops-audit.csv",
      });
      toast({
        title: "Export downloaded",
        message: "The CSV reflects your current audit filters.",
        tone: "success",
      });
    } catch (caught) {
      toast({ title: "Export failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setExporting(false);
    }
  };

  if (forbidden) {
    return (
      <>
        <PageHeader
          eyebrow="Governance"
          title="Audit trail"
          description="Tamper-evident record of every action performed in SentinelOps."
        />
        <AccessDenied description="The audit trail endpoints require the admin role. Your session does not have permission to view these records." />
      </>
    );
  }

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <>
      <PageHeader
        eyebrow="Governance"
        title="Audit trail"
        description="Every mutation is appended to a hash-chained, tamper-evident log. Inspect diffs, verify the chain and export evidence for compliance."
        actions={
          <>
            <Button variant="outline" onClick={() => void handleExport()} loading={exporting}>
              {!exporting ? <Download className="h-4 w-4" aria-hidden="true" /> : null}
              Export CSV
            </Button>
            <Button variant="secondary" onClick={() => void handleVerify()} loading={verifying}>
              {!verifying ? <ShieldCheck className="h-4 w-4" aria-hidden="true" /> : null}
              {verifying ? "Verifying chain…" : "Verify chain"}
            </Button>
          </>
        }
      />

      {/* Chain verification result */}
      {verifyError ? (
        <ErrorBanner
          className="mb-5"
          title="Chain verification failed to run"
          message={verifyError}
          onRetry={() => void handleVerify()}
          onDismiss={() => setVerifyError(null)}
        />
      ) : null}

      {verifyResult ? (
        verifyResult.valid ? (
          <div
            role="status"
            aria-live="polite"
            className="animate-slide-up mb-5 flex items-start gap-3 rounded-xl border border-emerald-500/35 bg-emerald-950/30 px-5 py-4 text-emerald-100"
          >
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-semibold text-emerald-100">
                Chain intact, {formatNumber(verifyResult.checked)} entries verified
              </p>
              <p className="mt-1 text-xs leading-relaxed text-emerald-100/80">
                {formatNumber(verifyResult.checked)} of {formatNumber(verifyResult.total)} audit
                entries were re-hashed in order; every link and entry hash matches. No gaps or
                tampering detected.
              </p>
            </div>
            <Badge tone="success">Verified</Badge>
          </div>
        ) : (
          <div
            role="alert"
            aria-live="assertive"
            className="animate-slide-up mb-5 rounded-xl border border-rose-500/45 bg-rose-950/35 px-5 py-4 text-rose-100"
          >
            <div className="flex items-start gap-3">
              <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-rose-400" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="text-sm font-bold uppercase tracking-wide text-rose-200">
                  Audit chain compromised — tampering detected
                </p>
                <p className="mt-1.5 text-sm leading-relaxed text-rose-100/90">
                  Verification stopped after {formatNumber(verifyResult.checked)} of{" "}
                  {formatNumber(verifyResult.total)} entries. The chain of trust is broken; treat
                  subsequent audit records as untrusted and investigate immediately.
                </p>
                <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="rounded-lg border border-rose-500/30 bg-rose-950/40 px-3 py-2">
                    <dt className="text-[10px] font-semibold uppercase tracking-wider text-rose-300/80">
                      first_broken_id
                    </dt>
                    <dd className="mt-0.5 font-mono text-sm font-semibold text-rose-100">
                      {verifyResult.first_broken_id ?? "—"}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-rose-500/30 bg-rose-950/40 px-3 py-2">
                    <dt className="text-[10px] font-semibold uppercase tracking-wider text-rose-300/80">
                      reason
                    </dt>
                    <dd className="mt-0.5 break-words text-sm text-rose-100">
                      {verifyResult.reason ?? "Unknown integrity failure"}
                    </dd>
                  </div>
                </dl>
              </div>
              <Badge tone="critical" className="shrink-0">
                Tampered
              </Badge>
            </div>
          </div>
        )
      ) : null}

      {/* Filters */}
      <section aria-label="Audit filters" className="panel mb-5 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <FilterLabel htmlFor="audit-search">Search</FilterLabel>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="audit-search"
                type="search"
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                maxLength={120}
                placeholder="Actor email, action or entity ID…"
                className={`${inputClass} pl-9`}
              />
            </div>
          </div>
          <div>
            <FilterLabel htmlFor="audit-action">Action (exact)</FilterLabel>
            <input
              id="audit-action"
              list="audit-action-options"
              value={actionInput}
              onChange={(event) => {
                setActionInput(event.target.value);
                setPage(1);
              }}
              maxLength={64}
              placeholder="e.g. finding.state_change"
              autoComplete="off"
              spellCheck={false}
              className={`${inputClass} font-mono text-xs`}
            />
            <datalist id="audit-action-options">
              {KNOWN_ACTIONS.map((action) => (
                <option key={action} value={action} />
              ))}
            </datalist>
          </div>
          <div>
            <FilterLabel htmlFor="audit-entity-type">Entity type (exact)</FilterLabel>
            <input
              id="audit-entity-type"
              list="audit-entity-options"
              value={entityTypeInput}
              onChange={(event) => {
                setEntityTypeInput(event.target.value);
                setPage(1);
              }}
              maxLength={32}
              placeholder="e.g. finding"
              autoComplete="off"
              spellCheck={false}
              className={`${inputClass} font-mono text-xs`}
            />
            <datalist id="audit-entity-options">
              {KNOWN_ENTITY_TYPES.map((entity) => (
                <option key={entity} value={entity} />
              ))}
            </datalist>
          </div>
          <div className="flex items-end">
            <Button
              variant="ghost"
              onClick={clearFilters}
              disabled={!hasFilters}
              className="w-full justify-center border border-slate-800 sm:w-auto"
            >
              <FilterX className="h-4 w-4" aria-hidden="true" />
              Clear filters
            </Button>
          </div>
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
          Action and entity type match exactly. Free-text search matches actor email, action and
          entity ID substrings.
        </p>
      </section>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 px-1">
        <p className="flex items-center gap-2 text-sm text-slate-400">
          <ScrollText className="h-4 w-4 text-slate-500" aria-hidden="true" />
          {loading && !data ? (
            "Loading audit events…"
          ) : (
            <>
              <span className="font-semibold text-slate-200">{total.toLocaleString("en-US")}</span>
              {total === 1 ? "entry" : "entries"}
              {data && data.pages > 1 ? ` · page ${data.page} of ${data.pages}` : ""}
            </>
          )}
        </p>
        {hasFilters ? <Badge tone="accent">Filters active</Badge> : null}
      </div>

      {loading ? (
        <TableSkeleton rows={8} columns={7} />
      ) : error ? (
        <ErrorBanner title="Could not load audit trail" message={error} onRetry={reload} />
      ) : items.length === 0 ? (
        <div className="panel">
          {hasFilters ? (
            <EmptyState
              icon={<FilterX className="h-5 w-5" aria-hidden="true" />}
              title="No audit entries match these filters"
              description="Action and entity type must match exactly. Clear the filters or pick an action from the suggestion list."
              action={
                <Button variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<FileClock className="h-5 w-5" aria-hidden="true" />}
              title="No audit entries yet"
              description="The audit chain is empty. Events will be recorded here as users sign in and mutate assets, findings, alerts and configuration."
            />
          )}
        </div>
      ) : (
        <>
          <Table>
            <THead>
              <tr>
                <TH>Created</TH>
                <TH>Actor</TH>
                <TH>Action</TH>
                <TH>Entity</TH>
                <TH>IP address</TH>
                <TH>Entry hash</TH>
                <TH align="right">Details</TH>
              </tr>
            </THead>
            <TBody>
              {items.map((entry) => {
                const expanded = expandedId === entry.id;
                const detailId = `audit-diff-${entry.id}`;
                return (
                  <Fragment key={entry.id}>
                    <TR className={expanded ? "bg-slate-800/40" : ""}>
                      <TD>
                        <span
                          className="whitespace-nowrap text-xs text-slate-300"
                          title={`${formatDateTime(entry.created_at, true)} · ${formatRelativeTime(entry.created_at)}`}
                        >
                          {formatDateTime(entry.created_at, true)}
                        </span>
                        <span className="mt-0.5 block font-mono text-[10px] text-slate-500">
                          #{entry.id}
                        </span>
                      </TD>
                      <TD className="max-w-[13rem]">
                        <span
                          className="block truncate text-xs text-slate-200"
                          title={entry.actor_id ?? "System event"}
                        >
                          {entry.actor_email ?? "system"}
                        </span>
                      </TD>
                      <TD>
                        <span className="inline-block rounded border border-indigo-500/25 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-indigo-200">
                          {entry.action}
                        </span>
                      </TD>
                      <TD className="max-w-[12rem]">
                        <span className="flex items-center gap-1.5">
                          <Badge tone="neutral">{entry.entity_type}</Badge>
                          {entry.entity_id ? (
                            <span
                              className="truncate font-mono text-[11px] text-slate-400"
                              title={entry.entity_id}
                            >
                              {shortHash(entry.entity_id, 10)}
                            </span>
                          ) : null}
                        </span>
                      </TD>
                      <TD>
                        <span className="font-mono text-xs text-slate-300">
                          {entry.ip ?? "—"}
                        </span>
                      </TD>
                      <TD>
                        <span
                          className="inline-flex items-center gap-1.5 font-mono text-xs text-cyan-200"
                          title={entry.entry_hash}
                        >
                          <Hash className="h-3 w-3 text-slate-500" aria-hidden="true" />
                          {shortHash(entry.entry_hash, 12)}
                        </span>
                      </TD>
                      <TD align="right">
                        <button
                          type="button"
                          onClick={() => setExpandedId(expanded ? null : entry.id)}
                          aria-expanded={expanded}
                          aria-controls={detailId}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/60 px-2 py-1 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                        >
                          {expanded ? (
                            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          {expanded ? "Hide diff" : "View diff"}
                        </button>
                      </TD>
                    </TR>
                    {expanded ? (
                      <tr id={detailId} className="bg-slate-950/70">
                        <td colSpan={7} className="px-4 py-4">
                          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.4fr_1fr]">
                            <div className="min-w-0">
                              <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                Detail diff (JSON)
                              </p>
                              <pre className="max-h-80 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-200">
                                {JSON.stringify(entry.diff ?? {}, null, 2)}
                              </pre>
                            </div>
                            <div className="min-w-0 space-y-3">
                              <div>
                                <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                  Entry hash
                                </p>
                                <code className="block break-all rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-[11px] text-cyan-200">
                                  {entry.entry_hash}
                                </code>
                              </div>
                              <div>
                                <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                  Previous hash
                                </p>
                                <code className="block break-all rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-[11px] text-slate-400">
                                  {entry.prev_hash}
                                </code>
                              </div>
                              <dl className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                                <div>
                                  <dt className="text-slate-500">Actor ID</dt>
                                  <dd className="mt-0.5 break-all font-mono text-slate-300">
                                    {entry.actor_id ?? "system"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-slate-500">Entity ID</dt>
                                  <dd className="mt-0.5 break-all font-mono text-slate-300">
                                    {entry.entity_id ?? "—"}
                                  </dd>
                                </div>
                              </dl>
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
            </TBody>
          </Table>

          <div className="mt-4">
            <Pagination
              page={data?.page ?? page}
              pages={data?.pages ?? 1}
              total={total}
              pageSize={data?.page_size ?? PAGE_SIZE}
              onPageChange={(next) => {
                setPage(next);
                setExpandedId(null);
                if (typeof window !== "undefined") {
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }
              }}
              itemLabel="entries"
            />
          </div>
        </>
      )}
    </>
  );
}

export default function AuditPage() {
  const { user } = useAuth();
  if (!canViewAudit(user?.role)) {
    return (
      <>
        <PageHeader
          eyebrow="Governance"
          title="Audit trail"
          description="Tamper-evident record of every action performed in SentinelOps."
        />
        <AccessDenied description="The audit trail and chain verification endpoints require the admin role. Ask an administrator if you need evidence exported." />
      </>
    );
  }
  return <AuditView />;
}
