"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  BellRing,
  Check,
  CheckCheck,
  Download,
  FilterX,
} from "lucide-react";

import { Badge, RuleBadge, SeverityBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { EmptyState, ErrorBanner } from "@/components/Feedback";
import { selectClass } from "@/components/FormField";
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
  ALERT_RULES,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  formatDateTime,
  formatRelativeTime,
} from "@/lib/format";
import { canAcknowledgeAlerts } from "@/lib/roles";
import type {
  AlertAckResponse,
  AlertRead,
  Page,
  Severity,
} from "@/lib/types";

const PAGE_SIZE = 25;

const HOURS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "Any time" },
  { value: "1", label: "Last hour" },
  { value: "24", label: "Last 24 hours" },
  { value: "168", label: "Last 7 days" },
  { value: "720", label: "Last 30 days" },
  { value: "2160", label: "Last 90 days" },
];

function summarizeDetails(details: Record<string, unknown> | null | undefined): string {
  if (!details) return "No details";
  const entries = Object.entries(details).filter(
    ([, value]) => value !== null && value !== undefined && value !== "",
  );
  if (entries.length === 0) return "No details";
  const summary = entries
    .slice(0, 3)
    .map(([key, value]) => {
      const text =
        typeof value === "string"
          ? value
          : typeof value === "number" || typeof value === "boolean"
            ? String(value)
            : JSON.stringify(value);
      return `${key}: ${text.length > 36 ? `${text.slice(0, 35)}…` : text}`;
    })
    .join(" · ");
  return entries.length > 3 ? `${summary} · +${entries.length - 3} more` : summary;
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

export default function AlertsPage() {
  const { user } = useAuth();
  const { toast } = useToast();
  const canAck = canAcknowledgeAlerts(user?.role);

  // Filters
  const [ruleId, setRuleId] = useState("");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [ackFilter, setAckFilter] = useState<"all" | "unacknowledged" | "acknowledged">("all");
  const [hours, setHours] = useState("");
  const [page, setPage] = useState(1);
  const [reloadKey, setReloadKey] = useState(0);

  // Data. `loadedKey` records which request the state reflects so `loading`
  // and `error` are derived during render rather than reset inside effects.
  const [data, setData] = useState<Page<AlertRead> | null>(null);
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);

  // Actions
  const [ackingId, setAckingId] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const filters = useMemo<QueryParams>(
    () => ({
      rule_id: ruleId || undefined,
      severity: severity || undefined,
      acknowledged:
        ackFilter === "all" ? undefined : ackFilter === "acknowledged",
      hours: hours || undefined,
    }),
    [ruleId, severity, ackFilter, hours],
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
    apiFetch<Page<AlertRead>>("/alerts", {
      query: { ...filters, page, page_size: PAGE_SIZE },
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
  }, [filters, page, requestKey]);

  const reload = useCallback(() => setReloadKey((current) => current + 1), []);

  const hasFilters = Boolean(ruleId || severity || ackFilter !== "all" || hours);

  const clearFilters = () => {
    setRuleId("");
    setSeverity("");
    setAckFilter("all");
    setHours("");
    setPage(1);
  };

  const handleAcknowledge = async (alert: AlertRead) => {
    if (ackingId || alert.is_acknowledged) return;
    setAckingId(alert.id);
    try {
      const result = await apiFetch<AlertAckResponse>(`/alerts/${alert.id}/acknowledge`, {
        method: "POST",
      });
      toast({
        title: "Alert acknowledged",
        message: `${alert.rule_id} ${alert.title} · ${alert.asset_hostname ?? "asset"}`,
        tone: "success",
      });
      if (ackFilter === "unacknowledged") {
        if (data && data.items.length === 1 && page > 1) setPage(page - 1);
        else reload();
      } else {
        setData((current) =>
          current
            ? {
                ...current,
                items: current.items.map((item) =>
                  item.id === alert.id
                    ? {
                        ...item,
                        is_acknowledged: result.is_acknowledged,
                        acknowledged_at: result.acknowledged_at,
                      }
                    : item,
                ),
              }
            : current,
        );
      }
    } catch (caught) {
      toast({ title: "Acknowledge failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setAckingId(null);
    }
  };

  const handleExport = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      await downloadFile("/alerts/export.csv", {
        query: filters,
        filename: "sentinelops-alerts.csv",
      });
      toast({
        title: "Export downloaded",
        message: "The CSV reflects your current alert filters.",
        tone: "success",
      });
    } catch (caught) {
      toast({ title: "Export failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setExporting(false);
    }
  };

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <>
      <PageHeader
        eyebrow="Detection & response"
        title="Alerts"
        description="Review rule-based detections from ingested application logs, acknowledge triaged alerts and export evidence as CSV."
        actions={
          <>
            <Button variant="outline" onClick={() => void handleExport()} loading={exporting}>
              {!exporting ? <Download className="h-4 w-4" aria-hidden="true" /> : null}
              Export CSV
            </Button>
            {!canAck ? <Badge tone="neutral">Read-only role</Badge> : null}
          </>
        }
      />

      <section aria-label="Alert filters" className="panel mb-5 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
          <div>
            <FilterLabel htmlFor="alerts-rule">Detection rule</FilterLabel>
            <select
              id="alerts-rule"
              value={ruleId}
              onChange={(event) => {
                setRuleId(event.target.value);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All rules</option>
              {ALERT_RULES.map((rule) => (
                <option key={rule.id} value={rule.id}>
                  {rule.id} · {rule.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="alerts-severity">Severity</FilterLabel>
            <select
              id="alerts-severity"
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
            <FilterLabel htmlFor="alerts-ack">Acknowledgement</FilterLabel>
            <select
              id="alerts-ack"
              value={ackFilter}
              onChange={(event) => {
                setAckFilter(event.target.value as "all" | "unacknowledged" | "acknowledged");
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="all">All alerts</option>
              <option value="unacknowledged">Unacknowledged only</option>
              <option value="acknowledged">Acknowledged only</option>
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="alerts-hours">Time window</FilterLabel>
            <select
              id="alerts-hours"
              value={hours}
              onChange={(event) => {
                setHours(event.target.value);
                setPage(1);
              }}
              className={selectClass}
            >
              {HOURS_OPTIONS.map((option) => (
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
        <div className="mt-4 grid grid-cols-1 gap-2 border-t border-slate-800/70 pt-3 text-[11px] leading-relaxed text-slate-500 sm:grid-cols-2 xl:grid-cols-4">
          {ALERT_RULES.map((rule) => (
            <p key={rule.id} title={rule.description}>
              <span className="font-mono font-semibold text-cyan-300/90">{rule.id}</span>{" "}
              <span className="font-medium text-slate-400">{rule.name}:</span> {rule.description}
            </p>
          ))}
        </div>
      </section>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 px-1">
        <p className="flex items-center gap-2 text-sm text-slate-400">
          <BellRing className="h-4 w-4 text-slate-500" aria-hidden="true" />
          {loading && !data ? (
            "Loading alerts…"
          ) : (
            <>
              <span className="font-semibold text-slate-200">{total.toLocaleString("en-US")}</span>
              {total === 1 ? "alert" : "alerts"}
              {data && data.pages > 1 ? ` · page ${data.page} of ${data.pages}` : ""}
            </>
          )}
        </p>
        {hasFilters ? <Badge tone="accent">Filters active</Badge> : null}
      </div>

      {loading ? (
        <TableSkeleton rows={7} columns={9} />
      ) : error ? (
        <ErrorBanner title="Could not load alerts" message={error} onRetry={reload} />
      ) : items.length === 0 ? (
        <div className="panel">
          {hasFilters ? (
            <EmptyState
              icon={<FilterX className="h-5 w-5" aria-hidden="true" />}
              title="No alerts match these filters"
              description="Widen the time window or clear the rule, severity and acknowledgement filters."
              action={
                <Button variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<CheckCheck className="h-5 w-5" aria-hidden="true" />}
              title="No alerts detected"
              description="Alerts appear here when ingested application logs trigger brute-force, impossible-travel, off-hours privilege-change or rate-anomaly rules."
            />
          )}
        </div>
      ) : (
        <>
          <Table>
            <THead>
              <tr>
                <TH>Severity</TH>
                <TH>Rule</TH>
                <TH>Alert</TH>
                <TH>Details summary</TH>
                <TH align="right">Count</TH>
                <TH>First seen</TH>
                <TH>Last seen</TH>
                <TH>Status</TH>
                {canAck ? (
                  <TH align="right">
                    <span className="sr-only">Action</span>
                    <span aria-hidden="true">Action</span>
                  </TH>
                ) : null}
              </tr>
            </THead>
            <TBody>
              {items.map((alert) => (
                <TR key={alert.id}>
                  <TD>
                    <SeverityBadge severity={alert.severity} />
                  </TD>
                  <TD>
                    <RuleBadge ruleId={alert.rule_id} />
                  </TD>
                  <TD className="max-w-[19rem]">
                    <p className="truncate font-medium text-slate-100" title={alert.title}>
                      {alert.title}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-xs text-slate-400">
                      {alert.asset_hostname ?? "unknown asset"}
                    </p>
                  </TD>
                  <TD className="max-w-[19rem]">
                    <span
                      className="block truncate font-mono text-[11px] text-slate-400"
                      title={JSON.stringify(alert.details ?? {}, null, 2)}
                    >
                      {summarizeDetails(alert.details)}
                    </span>
                  </TD>
                  <TD align="right">
                    <span className="font-mono text-sm font-semibold text-slate-100">
                      {alert.count}
                    </span>
                  </TD>
                  <TD>
                    <span
                      className="whitespace-nowrap text-xs text-slate-300"
                      title={formatDateTime(alert.first_seen_at, true)}
                    >
                      {formatRelativeTime(alert.first_seen_at)}
                    </span>
                  </TD>
                  <TD>
                    <span
                      className="whitespace-nowrap text-xs text-slate-300"
                      title={formatDateTime(alert.last_seen_at, true)}
                    >
                      {formatRelativeTime(alert.last_seen_at)}
                    </span>
                  </TD>
                  <TD>
                    {alert.is_acknowledged ? (
                      <Badge tone="success" dot title={formatDateTime(alert.acknowledged_at)}>
                        Acknowledged
                      </Badge>
                    ) : (
                      <Badge tone="warning" dot>
                        Unacknowledged
                      </Badge>
                    )}
                  </TD>
                  {canAck ? (
                    <TD align="right">
                      {alert.is_acknowledged ? (
                        <span className="text-xs text-slate-600">—</span>
                      ) : (
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={ackingId === alert.id}
                          disabled={ackingId !== null && ackingId !== alert.id}
                          onClick={() => void handleAcknowledge(alert)}
                          aria-label={`Acknowledge alert ${alert.title}`}
                        >
                          {ackingId !== alert.id ? (
                            <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
                          ) : null}
                          Acknowledge
                        </Button>
                      )}
                    </TD>
                  ) : null}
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
              itemLabel="alerts"
            />
          </div>
        </>
      )}
    </>
  );
}
