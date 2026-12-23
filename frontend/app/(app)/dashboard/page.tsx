"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BellRing,
  Bug,
  Clock,
  Flame,
  RefreshCw,
  Server,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge, RuleBadge, SeverityBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import {
  ChartCard,
  chartAxisTick,
  chartGridStroke,
  chartTooltipLabelStyle,
  chartTooltipStyle,
} from "@/components/ChartCard";
import { EmptyState, ErrorBanner } from "@/components/Feedback";
import { PageHeader } from "@/components/PageHeader";
import { ChartSkeleton, KpiSkeleton, Skeleton } from "@/components/Skeleton";
import { StatCard } from "@/components/StatCard";
import { useToast } from "@/components/Toast";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import {
  SEVERITY_HEX,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  alertRuleName,
  formatDate,
  formatDateTime,
  formatHours,
  formatNumber,
  formatRelativeTime,
  owaspShortLabel,
} from "@/lib/format";
import type { AlertRead, StatsSummary } from "@/lib/types";
import { useAlertSocket, type LiveStatus } from "@/lib/use-alert-socket";

const LIVE_META: Record<LiveStatus, { label: string; badge: string; dot: string }> = {
  live: {
    label: "Live",
    badge: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    dot: "bg-emerald-400 animate-pulse-dot",
  },
  connecting: {
    label: "Connecting…",
    badge: "border-slate-700 bg-slate-800/60 text-slate-300",
    dot: "bg-slate-400 animate-pulse",
  },
  reconnecting: {
    label: "Reconnecting…",
    badge: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    dot: "bg-amber-400 animate-pulse",
  },
  offline: {
    label: "Offline",
    badge: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    dot: "bg-rose-400",
  },
};

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-rose-400",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-slate-400",
};

function dayLabel(isoDate: string): string {
  const formatted = formatDate(`${isoDate}T00:00:00Z`);
  return formatted === "—" ? isoDate : formatted.split(",")[0];
}

interface FeedItem {
  id: string;
  rule_id: string;
  severity: string;
  title: string;
  asset_hostname: string;
  is_acknowledged: boolean;
  created_at: string;
}

export default function DashboardPage() {
  const { accessToken } = useAuth();
  const { toast } = useToast();
  const [stats, setStats] = useState<StatsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [liveAlerts, setLiveAlerts] = useState<AlertRead[]>([]);
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const fetchStats = useCallback(async (mode: "initial" | "manual" | "silent") => {
    try {
      const data = await apiFetch<StatsSummary>("/stats/summary");
      setStats(data);
      setError(null);
    } catch (caught) {
      if (mode !== "silent") setError(describeApiError(caught));
    }
  }, []);

  const loadStats = useCallback(
    async (mode: "manual" | "silent" = "manual") => {
      if (mode === "manual") setRefreshing(true);
      await fetchStats(mode);
      if (mode === "manual") setRefreshing(false);
    },
    [fetchStats],
  );

  useEffect(() => {
    let active = true;
    void (async () => {
      await fetchStats("initial");
      if (active) setLoading(false);
    })();
    return () => {
      active = false;
    };
  }, [fetchStats]);

  // Periodic silent refresh keeps the dashboard fresh even without live alerts.
  useEffect(() => {
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        void loadStats("silent");
      }
    }, 60_000);
    return () => clearInterval(timer);
  }, [loadStats]);

  useEffect(() => {
    return () => {
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
    };
  }, []);

  const handleLiveAlert = useCallback(
    (alert: AlertRead) => {
      setLiveAlerts((current) => [alert, ...current.filter((item) => item.id !== alert.id)].slice(0, 8));
      toast({
        title: `New ${alert.severity} alert`,
        message: `${alert.rule_id} ${alertRuleName(alert.rule_id)} · ${alert.title}`,
        tone: alert.severity === "critical" || alert.severity === "high" ? "warning" : "info",
      });
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      refreshTimer.current = setTimeout(() => {
        refreshTimer.current = null;
        void loadStats("silent");
      }, 1200);
    },
    [toast, loadStats],
  );

  const { status: liveStatus } = useAlertSocket({ token: accessToken, onAlert: handleLiveAlert });

  const severityData = useMemo(
    () =>
      SEVERITY_ORDER.map((severity) => ({
        key: severity,
        name: SEVERITY_LABELS[severity],
        value: Math.max(0, stats?.open_by_severity?.[severity] ?? 0),
        color: SEVERITY_HEX[severity],
      })),
    [stats],
  );
  const openTotal = severityData.reduce((sum, item) => sum + item.value, 0);
  const pieData = severityData.filter((item) => item.value > 0);
  const riskData = stats?.top_risk_assets ?? [];
  const owaspData = stats?.owasp_distribution ?? [];
  const maxOwasp = Math.max(1, ...owaspData.map((item) => item.count));
  const overTime = stats?.findings_over_time ?? [];

  const liveIds = useMemo(() => new Set(liveAlerts.map((alert) => alert.id)), [liveAlerts]);
  const feed = useMemo<FeedItem[]>(() => {
    const live: FeedItem[] = liveAlerts.map((alert) => ({
      id: alert.id,
      rule_id: alert.rule_id,
      severity: alert.severity,
      title: alert.title,
      asset_hostname: alert.asset_hostname ?? "unknown asset",
      is_acknowledged: alert.is_acknowledged,
      created_at: alert.created_at,
    }));
    const liveIdSet = new Set(live.map((item) => item.id));
    const recent: FeedItem[] = (stats?.recent_alerts ?? []).filter((item) => !liveIdSet.has(item.id));
    return [...live, ...recent].slice(0, 8);
  }, [liveAlerts, stats]);

  const liveMeta = LIVE_META[liveStatus];

  return (
    <>
      <PageHeader
        eyebrow="Overview"
        title="Security posture overview"
        description="Live view of your defensive posture across assets, vulnerability findings, detection alerts and remediation SLAs."
        actions={
          <Button
            variant="outline"
            onClick={() => void loadStats("manual")}
            loading={refreshing}
            aria-label="Refresh dashboard metrics"
          >
            {!refreshing ? <RefreshCw className="h-4 w-4" aria-hidden="true" /> : null}
            Refresh
          </Button>
        }
      />

      {error ? (
        <ErrorBanner
          className="mb-5"
          title="Could not load dashboard summary"
          message={error}
          onRetry={() => void loadStats("manual")}
          onDismiss={() => setError(null)}
        />
      ) : null}

      {loading && !stats ? (
        <div className="space-y-5">
          <KpiSkeleton />
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <ChartSkeleton />
            </div>
            <ChartSkeleton />
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <ChartSkeleton />
            </div>
            <ChartSkeleton />
          </div>
        </div>
      ) : stats ? (
        <div className="space-y-5">
          {/* KPI cards */}
          <section aria-label="Key posture indicators" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <StatCard
              label="Total assets"
              value={formatNumber(stats.total_assets)}
              hint="Registered, non-deleted assets in scope"
              tone="cyan"
              icon={<Server className="h-4 w-4" aria-hidden="true" />}
            />
            <StatCard
              label="Open findings"
              value={formatNumber(stats.open_findings)}
              hint={`${formatNumber(stats.total_findings)} total findings tracked`}
              tone="indigo"
              icon={<Bug className="h-4 w-4" aria-hidden="true" />}
            />
            <StatCard
              label="SLA breaches"
              value={formatNumber(stats.sla_breaches)}
              hint={`Overdue active findings · MTTR ${formatHours(stats.mttr_hours)}`}
              tone="rose"
              alert={stats.sla_breaches > 0}
              icon={<Clock className="h-4 w-4" aria-hidden="true" />}
            />
            <StatCard
              label="Critical open"
              value={formatNumber(stats.open_by_severity?.critical ?? 0)}
              hint="Active findings rated critical (CVSS ≥ 9.0)"
              tone="rose"
              alert={(stats.open_by_severity?.critical ?? 0) > 0}
              icon={<Flame className="h-4 w-4" aria-hidden="true" />}
            />
            <StatCard
              label="Alerts (24h)"
              value={formatNumber(stats.alerts_24h)}
              hint={`${formatNumber(stats.unacknowledged_alerts)} unacknowledged overall`}
              tone="amber"
              icon={<BellRing className="h-4 w-4" aria-hidden="true" />}
            />
          </section>

          {/* Findings over time + severity donut */}
          <div className="grid gap-4 lg:grid-cols-3">
            <ChartCard
              className="min-w-0 lg:col-span-2"
              title="Findings discovered over time"
              subtitle="New findings first seen per day across the last 14 days (UTC)."
              action={<Badge tone="neutral">MTTR {formatHours(stats.mttr_hours)}</Badge>}
            >
              {overTime.length === 0 ? (
                <EmptyState title="No trend data yet" description="Findings will appear here once scans or imports are ingested." />
              ) : (
                <div className="h-[260px] w-full min-w-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={overTime} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
                      <defs>
                        <linearGradient id="findingsAreaFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#818cf8" stopOpacity={0.45} />
                          <stop offset="100%" stopColor="#818cf8" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke={chartGridStroke} vertical={false} />
                      <XAxis
                        dataKey="date"
                        tickFormatter={dayLabel}
                        tick={chartAxisTick}
                        tickLine={false}
                        axisLine={false}
                        minTickGap={18}
                      />
                      <YAxis tick={chartAxisTick} tickLine={false} axisLine={false} allowDecimals={false} />
                      <Tooltip
                        contentStyle={chartTooltipStyle}
                        labelStyle={chartTooltipLabelStyle}
                        itemStyle={{ color: "#c7d2fe" }}
                        labelFormatter={(label) => formatDate(`${String(label)}T00:00:00Z`)}
                        formatter={(value) => [String(value), "Findings first seen"]}
                      />
                      <Area
                        type="monotone"
                        dataKey="count"
                        name="Findings first seen"
                        stroke="#818cf8"
                        strokeWidth={2.5}
                        fill="url(#findingsAreaFill)"
                        dot={{ r: 2.5, fill: "#818cf8", strokeWidth: 0 }}
                        activeDot={{ r: 5, fill: "#a5b4fc", stroke: "#1e1b4b", strokeWidth: 2 }}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </ChartCard>

            <ChartCard
              className="min-w-0"
              title="Open findings by severity"
              subtitle="Active findings only (open, triaged, in progress)."
            >
              {openTotal === 0 ? (
                <EmptyState
                  title="No open findings"
                  description="Every finding is currently mitigated or accepted."
                  icon={<ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />}
                />
              ) : (
                <div className="flex flex-col gap-4 sm:flex-row sm:items-center lg:flex-col">
                  <div className="relative mx-auto h-[190px] w-full max-w-[220px] shrink-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={pieData}
                          dataKey="value"
                          nameKey="name"
                          innerRadius={58}
                          outerRadius={82}
                          paddingAngle={2}
                          stroke="none"
                        >
                          {pieData.map((entry) => (
                            <Cell key={entry.key} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={chartTooltipStyle}
                          labelStyle={chartTooltipLabelStyle}
                          itemStyle={{ color: "#e2e8f0" }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                      <span className="text-2xl font-semibold text-slate-50">{formatNumber(openTotal)}</span>
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Open</span>
                    </div>
                  </div>
                  <ul className="grid flex-1 grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-1">
                    {severityData.map((item) => (
                      <li
                        key={item.key}
                        className="flex items-center justify-between gap-3 rounded-lg px-2 py-1 text-xs"
                      >
                        <span className="flex items-center gap-2 text-slate-300">
                          <span
                            className="h-2 w-2 rounded-full"
                            style={{ backgroundColor: item.color }}
                            aria-hidden="true"
                          />
                          {item.name}
                        </span>
                        <span className="font-mono font-semibold text-slate-200">{formatNumber(item.value)}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </ChartCard>
          </div>

          {/* Top risk assets + OWASP distribution */}
          <div className="grid gap-4 lg:grid-cols-3">
            <ChartCard
              className="min-w-0 lg:col-span-2"
              title="Top risk assets"
              subtitle="Weighted active-finding score: critical ×10, high ×6, medium ×3, low ×1. Rose bars have open critical findings."
            >
              {riskData.length === 0 ? (
                <EmptyState title="No active risk scored" description="Assets appear here once they have open findings." />
              ) : (
                <div className="h-[250px] w-full min-w-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={riskData}
                      layout="vertical"
                      margin={{ top: 4, right: 18, bottom: 0, left: 4 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke={chartGridStroke} horizontal={false} />
                      <XAxis type="number" tick={chartAxisTick} tickLine={false} axisLine={false} allowDecimals={false} />
                      <YAxis
                        type="category"
                        dataKey="hostname"
                        width={124}
                        tick={chartAxisTick}
                        tickLine={false}
                        axisLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: "rgba(148, 163, 184, 0.06)" }}
                        contentStyle={chartTooltipStyle}
                        labelStyle={chartTooltipLabelStyle}
                        itemStyle={{ color: "#a5f3fc" }}
                        formatter={(value, _name, item) => {
                          const entry = item?.payload as StatsSummary["top_risk_assets"][number] | undefined;
                          const suffix = entry
                            ? ` (${entry.open} open · ${entry.critical} critical · ${entry.high} high)`
                            : "";
                          return [`${String(value)}${suffix}`, "Risk score"];
                        }}
                      />
                      <Bar dataKey="risk_score" name="Risk score" radius={[0, 6, 6, 0]} barSize={16}>
                        {riskData.map((entry) => (
                          <Cell
                            key={entry.asset_id}
                            fill={entry.critical > 0 ? "#fb7185" : "#22d3ee"}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </ChartCard>

            <ChartCard
              className="min-w-0"
              title="OWASP Top 10:2025 exposure"
              subtitle="Open findings mapped to the 2025 categories."
              action={<Badge tone="neutral">{owaspData.length} categories</Badge>}
            >
              {owaspData.length === 0 ? (
                <EmptyState title="No OWASP-mapped findings" description="Open findings are classified automatically from CWE identifiers and text hints." />
              ) : (
                <ul className="space-y-3">
                  {owaspData.map((item) => (
                    <li key={item.category}>
                      <div className="flex items-center justify-between gap-3 text-xs">
                        <span className="flex min-w-0 items-center gap-2">
                          <span className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-300">
                            {item.category}
                          </span>
                          <span className="truncate text-slate-300" title={item.label}>
                            {item.label
                              ? item.label.replace(/^A\d+:2025\s*-\s*/, "")
                              : owaspShortLabel(item.category)}
                          </span>
                        </span>
                        <span className="font-mono font-semibold text-slate-200">{formatNumber(item.count)}</span>
                      </div>
                      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800/80">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-indigo-500 to-cyan-400"
                          style={{ width: `${Math.max(6, Math.round((item.count / maxOwasp) * 100))}%` }}
                        />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </ChartCard>
          </div>

          {/* Live alerts feed */}
          <ChartCard
            title="Recent alerts"
            subtitle="Detection alerts from log analysis, updated in real time over WebSocket."
            action={
              <div className="flex items-center gap-2">
                <span
                  role="status"
                  aria-live="polite"
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-semibold ${liveMeta.badge}`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${liveMeta.dot}`} aria-hidden="true" />
                  {liveMeta.label}
                </span>
                <Link
                  href="/alerts"
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700/80 bg-slate-900/60 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-600 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                >
                  View all
                  <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>
            }
          >
            {feed.length === 0 ? (
              <EmptyState
                title="No alerts yet"
                description="Alerts fire when ingested application logs match brute-force, impossible-travel, off-hours privilege change or rate-anomaly rules."
                icon={<Activity className="h-5 w-5" aria-hidden="true" />}
              />
            ) : (
              <ul className="space-y-2" aria-live="polite" aria-label="Recent alerts feed">
                {feed.map((item) => (
                  <li
                    key={item.id}
                    className={`flex flex-col gap-2 rounded-xl border px-4 py-3 transition-colors sm:flex-row sm:items-center sm:justify-between ${
                      liveIds.has(item.id)
                        ? "border-indigo-500/35 bg-indigo-500/[0.06]"
                        : "border-slate-800/80 bg-slate-950/40"
                    }`}
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <span
                        className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[item.severity] ?? "bg-slate-400"}`}
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-100">
                          {item.title}
                          {liveIds.has(item.id) ? (
                            <span className="ml-2 rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-indigo-300">
                              New
                            </span>
                          ) : null}
                        </p>
                        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                          <RuleBadge ruleId={item.rule_id} />
                          <span className="font-mono text-slate-300">{item.asset_hostname}</span>
                          <span aria-hidden="true">·</span>
                          <span title={formatDateTime(item.created_at)}>
                            {formatRelativeTime(item.created_at)}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 pl-5 sm:pl-0">
                      <Badge tone={item.is_acknowledged ? "success" : "warning"} dot>
                        {item.is_acknowledged ? "Acknowledged" : "Unacknowledged"}
                      </Badge>
                      <SeverityBadge severity={item.severity} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </ChartCard>
        </div>
      ) : (
        <div className="panel p-10">
          <EmptyState
            title="Summary unavailable"
            description="The dashboard summary could not be loaded. Check the API connection and try again."
            icon={<AlertTriangle className="h-5 w-5" aria-hidden="true" />}
          />
        </div>
      )}

      {loading && stats ? (
        <div className="mt-4 flex items-center gap-2">
          <Skeleton className="h-3 w-32" />
        </div>
      ) : null}
    </>
  );
}
