"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bug,
  Download,
  FilterX,
  Plus,
  Search,
  SlidersHorizontal,
  Upload,
} from "lucide-react";

import { Badge, OverdueBadge, SeverityBadge, StateBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EmptyState, ErrorBanner } from "@/components/Feedback";
import { inputClass, selectClass } from "@/components/FormField";
import { PageHeader } from "@/components/PageHeader";
import { Pagination } from "@/components/Pagination";
import { TableSkeleton } from "@/components/Skeleton";
import { TBody, TD, TH, THead, TR, Table } from "@/components/Table";
import { useToast } from "@/components/Toast";
import {
  apiFetch,
  describeApiError,
  downloadFile,
  type QueryParams,
} from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import {
  FINDING_STATES,
  OWASP_CATEGORIES,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  STATE_LABELS,
  formatCvss,
  formatDate,
  formatDateTime,
  formatRelativeTime,
  formatTimeUntil,
  owaspShortLabel,
} from "@/lib/format";
import { canDeleteFindings, canManageFindings } from "@/lib/roles";
import type {
  AssetOption,
  AssetOptionsResponse,
  FindingRead,
  FindingSort,
  FindingState,
  OwaspCategory,
  Page,
  Severity,
} from "@/lib/types";

import { FindingDrawer } from "./FindingDrawer";
import { FindingFormModal } from "./FindingFormModal";
import { ImportModal } from "./ImportModal";

const PAGE_SIZE = 20;

const SORT_OPTIONS: Array<{ value: FindingSort; label: string }> = [
  { value: "risk", label: "Highest risk (CVSS)" },
  { value: "cvss", label: "CVSS score" },
  { value: "sla", label: "SLA due soonest" },
  { value: "newest", label: "Newest first seen" },
  { value: "oldest", label: "Oldest first seen" },
];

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

export default function FindingsPage() {
  const { user } = useAuth();
  const { toast } = useToast();
  const role = user?.role;
  const canMutate = canManageFindings(role);
  const canDelete = canDeleteFindings(role);

  // Filters
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [stateFilter, setStateFilter] = useState<"" | FindingState>("");
  const [owasp, setOwasp] = useState<"" | OwaspCategory>("");
  const [assetId, setAssetId] = useState("");
  const [overdue, setOverdue] = useState<"all" | "overdue" | "not_overdue">("all");
  const [sort, setSort] = useState<FindingSort>("risk");
  const [page, setPage] = useState(1);
  const [reloadKey, setReloadKey] = useState(0);

  // Data. `loadedKey` records which request the state reflects so `loading`
  // and `error` are derived during render rather than reset inside effects.
  const [data, setData] = useState<Page<FindingRead> | null>(null);
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [assets, setAssets] = useState<AssetOption[]>([]);

  // Actions / dialogs
  const [exporting, setExporting] = useState(false);
  const [selected, setSelected] = useState<FindingRead | null>(null);
  const [transitioningTo, setTransitioningTo] = useState<FindingState | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<FindingRead | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);

  // Debounce the free-text search so each keystroke does not hit the API.
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput), 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    let active = true;
    apiFetch<AssetOptionsResponse>("/assets/options")
      .then((response) => {
        if (active) setAssets(response.assets);
      })
      .catch(() => {
        // The asset filter simply stays empty; the page-level error covers outages.
      });
    return () => {
      active = false;
    };
  }, []);

  const filters = useMemo<QueryParams>(
    () => ({
      severity: severity || undefined,
      state: stateFilter || undefined,
      owasp: owasp || undefined,
      asset_id: assetId || undefined,
      search: debouncedSearch.trim() || undefined,
      overdue: overdue === "all" ? undefined : overdue === "overdue",
    }),
    [severity, stateFilter, owasp, assetId, debouncedSearch, overdue],
  );

  const requestKey = useMemo(
    () => JSON.stringify({ filters, page, sort, reloadKey }),
    [filters, page, sort, reloadKey],
  );
  const loading = loadedKey !== requestKey;
  const error = failure?.key === requestKey ? failure.message : null;

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    apiFetch<Page<FindingRead>>("/findings", {
      query: { ...filters, page, page_size: PAGE_SIZE, sort },
      signal: controller.signal,
    })
      .then((response) => {
        if (!active) return;
        setData(response);
        setFailure(null);
        setLoadedKey(requestKey);
        if (response.pages >= 1 && page > response.pages) {
          setPage(response.pages);
        }
      })
      .catch((caught: unknown) => {
        if (!active || controller.signal.aborted) return;
        setFailure({ key: requestKey, message: describeApiError(caught) });
        setLoadedKey(requestKey);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [filters, page, sort, requestKey]);

  const reload = useCallback(() => setReloadKey((current) => current + 1), []);

  const hasFilters = Boolean(
    searchInput.trim() ||
      severity ||
      stateFilter ||
      owasp ||
      assetId ||
      overdue !== "all",
  );

  const clearFilters = () => {
    setSearchInput("");
    setDebouncedSearch("");
    setSeverity("");
    setStateFilter("");
    setOwasp("");
    setAssetId("");
    setOverdue("all");
    setPage(1);
  };

  const handleExport = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      const exportFilters: QueryParams = {
        severity: severity || undefined,
        state: stateFilter || undefined,
        owasp: owasp || undefined,
        asset_id: assetId || undefined,
        search: searchInput.trim() || undefined,
        overdue: overdue === "all" ? undefined : overdue === "overdue",
      };
      await downloadFile("/findings/export.csv", {
        query: exportFilters,
        filename: "sentinelops-findings.csv",
      });
      toast({
        title: "Export downloaded",
        message: "The CSV reflects your current filters.",
        tone: "success",
      });
    } catch (caught) {
      toast({ title: "Export failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setExporting(false);
    }
  };

  const handleTransition = async (finding: FindingRead, target: FindingState) => {
    if (transitioningTo) return;
    setTransitioningTo(target);
    try {
      const updated = await apiFetch<FindingRead>(`/findings/${finding.id}/state`, {
        method: "PATCH",
        body: { state: target },
      });
      setSelected((current) => (current && current.id === updated.id ? updated : current));
      setData((current) =>
        current
          ? {
              ...current,
              items: current.items.map((item) => (item.id === updated.id ? updated : item)),
            }
          : current,
      );
      toast({
        title: "Finding updated",
        message: `State changed to ${STATE_LABELS[target]}.`,
        tone: "success",
      });
      reload();
    } catch (caught) {
      toast({ title: "Transition rejected", message: describeApiError(caught), tone: "error" });
    } finally {
      setTransitioningTo(null);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    try {
      await apiFetch<void>(`/findings/${deleteTarget.id}`, { method: "DELETE" });
      toast({ title: "Finding deleted", message: `“${deleteTarget.title}” was removed.`, tone: "success" });
      setSelected((current) => (current?.id === deleteTarget.id ? null : current));
      setDeleteTarget(null);
      if (data && data.items.length === 1 && page > 1) {
        setPage(page - 1);
      } else {
        reload();
      }
    } catch (caught) {
      toast({ title: "Delete failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setDeleting(false);
    }
  };

  const handleCreated = (finding: FindingRead) => {
    setCreateOpen(false);
    toast({
      title: "Finding created",
      message: `${finding.title} · ${finding.severity.toUpperCase()}`,
      tone: "success",
    });
    if (page !== 1) setPage(1);
    else reload();
  };

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <>
      <PageHeader
        eyebrow="Vulnerability management"
        title="Findings"
        description="Triage scanner and manual findings, follow SLA deadlines and move each finding through its remediation state machine."
        actions={
          <>
            <Button variant="outline" onClick={() => void handleExport()} loading={exporting}>
              {!exporting ? <Download className="h-4 w-4" aria-hidden="true" /> : null}
              Export CSV
            </Button>
            {canMutate ? (
              <>
                <Button variant="secondary" onClick={() => setImportOpen(true)}>
                  <Upload className="h-4 w-4" aria-hidden="true" />
                  Import report
                </Button>
                <Button onClick={() => setCreateOpen(true)}>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  Create finding
                </Button>
              </>
            ) : (
              <Badge tone="neutral">Read-only role</Badge>
            )}
          </>
        }
      />

      {/* Filters */}
      <section aria-label="Finding filters" className="panel mb-5 space-y-3 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <FilterLabel htmlFor="findings-search">Search</FilterLabel>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="findings-search"
                type="search"
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                maxLength={120}
                placeholder="Title, CVE or path…"
                className={`${inputClass} pl-9`}
              />
            </div>
          </div>
          <div>
            <FilterLabel htmlFor="findings-severity">Severity</FilterLabel>
            <select
              id="findings-severity"
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value as "" | Severity);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All severities</option>
              {SEVERITY_ORDER.map((item) => (
                <option key={item} value={item}>
                  {SEVERITY_LABELS[item]}
                </option>
              ))}
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="findings-state">State</FilterLabel>
            <select
              id="findings-state"
              value={stateFilter}
              onChange={(event) => {
                setStateFilter(event.target.value as "" | FindingState);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All states</option>
              {FINDING_STATES.map((item) => (
                <option key={item} value={item}>
                  {STATE_LABELS[item]}
                </option>
              ))}
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="findings-owasp">OWASP Top 10:2025</FilterLabel>
            <select
              id="findings-owasp"
              value={owasp}
              onChange={(event) => {
                setOwasp(event.target.value as "" | OwaspCategory);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All categories</option>
              {OWASP_CATEGORIES.map((category) => (
                <option key={category.code} value={category.code}>
                  {category.code} · {category.short}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <FilterLabel htmlFor="findings-asset">Asset</FilterLabel>
            <select
              id="findings-asset"
              value={assetId}
              onChange={(event) => {
                setAssetId(event.target.value);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All assets</option>
              {assets.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                </option>
              ))}
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="findings-overdue">SLA status</FilterLabel>
            <select
              id="findings-overdue"
              value={overdue}
              onChange={(event) => {
                setOverdue(event.target.value as "all" | "overdue" | "not_overdue");
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="all">Any SLA status</option>
              <option value="overdue">Overdue only</option>
              <option value="not_overdue">Not overdue</option>
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="findings-sort">Sort by</FilterLabel>
            <select
              id="findings-sort"
              value={sort}
              onChange={(event) => {
                setSort(event.target.value as FindingSort);
                setPage(1);
              }}
              className={selectClass}
            >
              {SORT_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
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
      </section>

      {/* Results header */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 px-1">
        <p className="flex items-center gap-2 text-sm text-slate-400">
          <SlidersHorizontal className="h-4 w-4 text-slate-500" aria-hidden="true" />
          {loading && !data ? (
            "Loading findings…"
          ) : (
            <>
              <span className="font-semibold text-slate-200">{total.toLocaleString("en-US")}</span>
              {total === 1 ? "finding" : "findings"}
              {data && data.pages > 1 ? ` · page ${data.page} of ${data.pages}` : ""}
            </>
          )}
        </p>
        {hasFilters ? <Badge tone="accent">Filters active</Badge> : null}
      </div>

      {loading ? (
        <TableSkeleton rows={7} columns={7} />
      ) : error ? (
        <ErrorBanner
          title="Could not load findings"
          message={error}
          onRetry={reload}
        />
      ) : items.length === 0 ? (
        <div className="panel">
          {hasFilters ? (
            <EmptyState
              icon={<FilterX className="h-5 w-5" aria-hidden="true" />}
              title="No findings match these filters"
              description="Try a broader search, a different severity or clear the filters to see every finding."
              action={
                <Button variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<Bug className="h-5 w-5" aria-hidden="true" />}
              title="No findings recorded yet"
              description={
                canMutate
                  ? "Create a finding manually or import a Trivy, ZAP or generic JSON report to populate the backlog."
                  : "Once scans are imported or findings are created, they will appear here."
              }
              action={
                canMutate ? (
                  <div className="flex flex-wrap justify-center gap-2">
                    <Button variant="secondary" onClick={() => setImportOpen(true)}>
                      <Upload className="h-4 w-4" aria-hidden="true" />
                      Import report
                    </Button>
                    <Button onClick={() => setCreateOpen(true)}>
                      <Plus className="h-4 w-4" aria-hidden="true" />
                      Create finding
                    </Button>
                  </div>
                ) : undefined
              }
            />
          )}
        </div>
      ) : (
        <>
          <Table>
            <THead>
              <tr>
                <TH>Severity</TH>
                <TH>Finding</TH>
                <TH>Asset</TH>
                <TH align="right">CVSS</TH>
                <TH>State</TH>
                <TH>SLA due</TH>
                <TH>First seen</TH>
              </tr>
            </THead>
            <TBody>
              {items.map((finding) => (
                <TR
                  key={finding.id}
                  onClick={() => setSelected(finding)}
                  ariaLabel={`Open finding ${finding.title}`}
                >
                  <TD>
                    <div className="flex flex-col items-start gap-1">
                      <SeverityBadge severity={finding.severity} />
                    </div>
                  </TD>
                  <TD className="max-w-[22rem]">
                    <p className="truncate font-medium text-slate-100" title={finding.title}>
                      {finding.title}
                    </p>
                    <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-400">
                      {finding.cve_id ? (
                        <span className="font-mono text-amber-200/90">{finding.cve_id}</span>
                      ) : null}
                      <span title={finding.owasp_label ?? undefined}>
                        {finding.owasp_category} · {owaspShortLabel(finding.owasp_category)}
                      </span>
                    </p>
                  </TD>
                  <TD>
                    <span className="font-mono text-xs text-slate-200">
                      {finding.asset_hostname ?? "—"}
                    </span>
                  </TD>
                  <TD align="right">
                    <span className="font-mono text-sm font-semibold text-slate-100">
                      {formatCvss(finding.cvss_score)}
                    </span>
                  </TD>
                  <TD>
                    <StateBadge state={finding.state} />
                  </TD>
                  <TD>
                    {finding.sla_due_at ? (
                      <div className="flex flex-col items-start gap-1">
                        <span
                          className={`text-xs font-medium ${
                            finding.is_overdue ? "text-rose-300" : "text-slate-200"
                          }`}
                          title={formatDateTime(finding.sla_due_at)}
                        >
                          {formatDate(finding.sla_due_at)}
                        </span>
                        {finding.is_overdue ? (
                          <OverdueBadge />
                        ) : (
                          <span className="text-[11px] text-slate-500">
                            {formatTimeUntil(finding.sla_due_at)}
                          </span>
                        )}
                      </div>
                    ) : (
                      <span className="text-xs text-slate-500">No SLA</span>
                    )}
                  </TD>
                  <TD>
                    <span
                      className="whitespace-nowrap text-xs text-slate-300"
                      title={formatDateTime(finding.first_seen)}
                    >
                      {formatRelativeTime(finding.first_seen)}
                    </span>
                  </TD>
                </TR>
              ))}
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
                if (typeof window !== "undefined") {
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }
              }}
              itemLabel="findings"
            />
          </div>
        </>
      )}

      <FindingDrawer
        finding={selected}
        canManage={canMutate}
        canDelete={canDelete}
        transitioningTo={transitioningTo}
        onClose={() => setSelected(null)}
        onTransition={(finding, next) => void handleTransition(finding, next)}
        onRequestDelete={(finding) => setDeleteTarget(finding)}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete this finding?"
        description={
          <>
            <span className="font-medium text-slate-100">{deleteTarget?.title}</span> will be
            permanently removed and the deletion recorded in the audit trail. This cannot be
            undone.
          </>
        }
        confirmLabel="Delete finding"
        loading={deleting}
        onConfirm={() => void handleDelete()}
        onClose={() => {
          if (!deleting) setDeleteTarget(null);
        }}
      />

      {createOpen ? (
        <FindingFormModal
          assets={assets}
          onClose={() => setCreateOpen(false)}
          onCreated={handleCreated}
        />
      ) : null}

      {importOpen ? (
        <ImportModal
          onClose={() => setImportOpen(false)}
          onImported={(summary) => {
            toast({
              title: `${summary.scanner.toUpperCase()} import complete`,
              message: `${summary.created} created · ${summary.updated} updated · ${summary.total_processed} processed`,
              tone: "success",
            });
            if (page !== 1) setPage(1);
            else reload();
          }}
        />
      ) : null}
    </>
  );
}
