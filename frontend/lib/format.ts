/**
 * Pure formatting and presentation-metadata helpers shared across the console.
 * Everything here is deterministic and framework-agnostic so it can be unit tested.
 */

import type {
  AlertRuleId,
  Criticality,
  FindingState,
  OwaspCategory,
  Role,
  Severity,
} from "./types";

export type Tone =
  | "neutral"
  | "info"
  | "accent"
  | "cyan"
  | "success"
  | "warning"
  | "danger"
  | "critical";

/* ----------------------------------------------------------------------- dates */

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

const EMPTY = "—";

export function parseDate(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value);
}

/** "Dec 23, 2026" in UTC, or an em dash for missing/invalid input. */
export function formatDate(value: string | number | Date | null | undefined): string {
  const date = parseDate(value);
  if (!date) return EMPTY;
  return `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}, ${date.getUTCFullYear()}`;
}

/** "Dec 23, 2026 · 14:05 UTC". Set `withSeconds` for audit-style precision. */
export function formatDateTime(
  value: string | number | Date | null | undefined,
  withSeconds = false,
): string {
  const date = parseDate(value);
  if (!date) return EMPTY;
  const time = `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}${
    withSeconds ? `:${pad2(date.getUTCSeconds())}` : ""
  }`;
  return `${formatDate(date)} · ${time} UTC`;
}

/**
 * Human-friendly relative time ("5m ago", "in 3h", "just now"). Accepts an
 * explicit `now` so tests are deterministic.
 */
export function formatRelativeTime(
  value: string | number | Date | null | undefined,
  now: number | Date = Date.now(),
): string {
  const date = parseDate(value);
  if (!date) return EMPTY;
  const nowMs = now instanceof Date ? now.getTime() : now;
  const diffMs = nowMs - date.getTime();
  const absSeconds = Math.abs(diffMs) / 1000;
  const future = diffMs < 0;

  if (absSeconds < 45) return "just now";
  const minutes = Math.floor(absSeconds / 60);
  if (minutes < 60) return future ? `in ${Math.max(1, minutes)}m` : `${Math.max(1, minutes)}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return future ? `in ${hours}h` : `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return future ? `in ${days}d` : `${days}d ago`;
  return formatDate(date);
}

/** Remaining (positive) or elapsed (negative) time until an ISO timestamp. */
export function formatTimeUntil(
  value: string | number | Date | null | undefined,
  now: number | Date = Date.now(),
): string {
  const date = parseDate(value);
  if (!date) return EMPTY;
  const nowMs = now instanceof Date ? now.getTime() : now;
  const diffMs = date.getTime() - nowMs;
  const absMinutes = Math.floor(Math.abs(diffMs) / 60000);
  const prefix = diffMs >= 0 ? "due in " : "overdue by ";
  if (absMinutes < 1) return diffMs >= 0 ? "due now" : "overdue";
  if (absMinutes < 60) return `${prefix}${absMinutes}m`;
  const hours = Math.floor(absMinutes / 60);
  if (hours < 24) return `${prefix}${hours}h`;
  const days = Math.floor(hours / 24);
  return `${prefix}${days}d`;
}

/* --------------------------------------------------------------------- numbers */

const numberFormatter = new Intl.NumberFormat("en-US");

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return EMPTY;
  return numberFormatter.format(value);
}

export function formatCvss(score: number | null | undefined): string {
  if (score === null || score === undefined || Number.isNaN(score)) return EMPTY;
  return score.toFixed(1);
}

export function formatHours(hours: number | null | undefined): string {
  if (hours === null || hours === undefined || Number.isNaN(hours)) return EMPTY;
  return `${hours.toFixed(1)} h`;
}

export function percentage(part: number, total: number): number {
  if (!total) return 0;
  return Math.round((part / total) * 100);
}

export function shortHash(value: string | null | undefined, length = 12): string {
  if (!value) return EMPTY;
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

/* ----------------------------------------------------------------------- enums */

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const SEVERITY_TONE: Record<string, Tone> = {
  critical: "critical",
  high: "danger",
  medium: "warning",
  low: "info",
  info: "neutral",
};

export const SEVERITY_HEX: Record<string, string> = {
  critical: "#fb7185",
  high: "#fb923c",
  medium: "#facc15",
  low: "#38bdf8",
  info: "#94a3b8",
};

export const CRITICALITY_LABELS: Record<Criticality, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const CRITICALITY_TONE: Record<string, Tone> = {
  critical: "critical",
  high: "danger",
  medium: "warning",
  low: "info",
};

export const FINDING_STATES: FindingState[] = [
  "open",
  "triaged",
  "in_progress",
  "mitigated",
  "accepted_risk",
];

export const STATE_LABELS: Record<FindingState, string> = {
  open: "Open",
  triaged: "Triaged",
  in_progress: "In Progress",
  mitigated: "Mitigated",
  accepted_risk: "Accepted Risk",
};

export const STATE_TONE: Record<string, Tone> = {
  open: "info",
  triaged: "accent",
  in_progress: "warning",
  mitigated: "success",
  accepted_risk: "neutral",
};

/**
 * Mirrors `ALLOWED_TRANSITIONS` in `backend/app/services/findings.py`.
 * The backend rejects anything else with 422; the UI only offers valid targets.
 */
export const ALLOWED_TRANSITIONS: Record<FindingState, FindingState[]> = {
  open: ["triaged", "in_progress", "mitigated", "accepted_risk"],
  triaged: ["in_progress", "mitigated", "accepted_risk"],
  in_progress: ["triaged", "mitigated", "accepted_risk"],
  mitigated: ["open"],
  accepted_risk: ["open", "mitigated"],
};

export const ACTIVE_FINDING_STATES: FindingState[] = ["open", "triaged", "in_progress"];

export function nextStates(state: FindingState): FindingState[] {
  return ALLOWED_TRANSITIONS[state] ?? [];
}

export const TRANSITION_TONE: Record<FindingState, Tone> = {
  open: "info",
  triaged: "accent",
  in_progress: "warning",
  mitigated: "success",
  accepted_risk: "neutral",
};

export const ROLE_TONE: Record<Role, Tone> = {
  admin: "accent",
  analyst: "cyan",
  viewer: "neutral",
};

export interface OwaspMeta {
  code: OwaspCategory;
  label: string;
  short: string;
}

/** OWASP Top 10:2025 categories, matching `backend/app/services/mapping_owasp2025.py`. */
export const OWASP_CATEGORIES: OwaspMeta[] = [
  { code: "A01", label: "A01:2025 - Broken Access Control", short: "Broken Access Control" },
  { code: "A02", label: "A02:2025 - Security Misconfiguration", short: "Security Misconfiguration" },
  { code: "A03", label: "A03:2025 - Software Supply Chain Failures", short: "Supply Chain Failures" },
  { code: "A04", label: "A04:2025 - Cryptographic Failures", short: "Cryptographic Failures" },
  { code: "A05", label: "A05:2025 - Injection", short: "Injection" },
  { code: "A06", label: "A06:2025 - Insecure Design", short: "Insecure Design" },
  { code: "A07", label: "A07:2025 - Authentication Failures", short: "Authentication Failures" },
  { code: "A08", label: "A08:2025 - Software or Data Integrity Failures", short: "Data Integrity Failures" },
  { code: "A09", label: "A09:2025 - Security Logging & Alerting Failures", short: "Logging & Alerting" },
  { code: "A10", label: "A10:2025 - Mishandling of Exceptional Conditions", short: "Exceptional Conditions" },
];

const OWASP_BY_CODE = new Map(OWASP_CATEGORIES.map((item) => [item.code, item]));

export function owaspShortLabel(code: string | null | undefined): string {
  if (!code) return EMPTY;
  return OWASP_BY_CODE.get(code.toUpperCase().slice(0, 3) as OwaspCategory)?.short ?? code;
}

export function owaspFullLabel(code: string | null | undefined): string {
  if (!code) return EMPTY;
  return OWASP_BY_CODE.get(code.toUpperCase().slice(0, 3) as OwaspCategory)?.label ?? code;
}

/* ---------------------------------------------------------------------- alerts */

export interface AlertRuleMeta {
  id: AlertRuleId;
  name: string;
  description: string;
  defaultSeverity: Severity;
}

/** Mirrors `backend/app/services/log_analysis.py`. */
export const ALERT_RULES: AlertRuleMeta[] = [
  {
    id: "R1",
    name: "Brute Force",
    description: "≥ 5 failed logins from one source IP within 5 minutes.",
    defaultSeverity: "high",
  },
  {
    id: "R2",
    name: "Impossible Travel",
    description: "Same user authenticated from two countries within one hour.",
    defaultSeverity: "critical",
  },
  {
    id: "R3",
    name: "Off-Hours Privilege Change",
    description: "Permission change outside 18:00–06:00 or on a weekend.",
    defaultSeverity: "medium",
  },
  {
    id: "R4",
    name: "Rate Anomaly",
    description: "Hourly event volume above 10× the asset's 7-day baseline.",
    defaultSeverity: "medium",
  },
];

const RULES_BY_ID = new Map(ALERT_RULES.map((rule) => [rule.id, rule]));

export function alertRuleName(ruleId: string | null | undefined): string {
  if (!ruleId) return EMPTY;
  return RULES_BY_ID.get(ruleId.toUpperCase() as AlertRuleId)?.name ?? ruleId;
}

export function alertRuleDescription(ruleId: string | null | undefined): string {
  if (!ruleId) return "";
  return RULES_BY_ID.get(ruleId.toUpperCase() as AlertRuleId)?.description ?? "";
}

/* ---------------------------------------------------------------------- miscel */

export function classNames(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function titleCase(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

export function truncate(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, Math.max(0, maxLength - 1))}…`;
}

/** Parse a comma-separated list ("CWE-89, 79") into a trimmed, de-duplicated array. */
export function parseCommaList(value: string): string[] {
  const result: string[] = [];
  for (const part of value.split(",")) {
    const trimmed = part.trim();
    if (trimmed && !result.includes(trimmed)) result.push(trimmed);
  }
  return result;
}
