import { describe, expect, it } from "vitest";
import {
  ALERT_RULES,
  ALLOWED_TRANSITIONS,
  FINDING_STATES,
  OWASP_CATEGORIES,
  SEVERITY_ORDER,
  alertRuleDescription,
  alertRuleName,
  formatCvss,
  formatDate,
  formatDateTime,
  formatHours,
  formatNumber,
  formatRelativeTime,
  formatTimeUntil,
  nextStates,
  owaspFullLabel,
  owaspShortLabel,
  parseCommaList,
  percentage,
  shortHash,
  titleCase,
  truncate,
} from "@/lib/format";

describe("format helpers", () => {
  const now = Date.UTC(2026, 11, 23, 12, 0, 0); // 2026-12-23T12:00:00Z

  it("formats dates in UTC", () => {
    expect(formatDate("2026-12-23T09:05:00Z")).toBe("Dec 23, 2026");
    expect(formatDateTime("2026-12-23T09:05:00Z")).toBe("Dec 23, 2026 · 09:05 UTC");
    expect(formatDateTime("2026-12-23T09:05:07Z", true)).toBe("Dec 23, 2026 · 09:05:07 UTC");
    expect(formatDate(null)).toBe("—");
    expect(formatDateTime("not-a-date")).toBe("—");
  });

  it("formats relative times for past and future", () => {
    expect(formatRelativeTime(new Date(now - 10_000), now)).toBe("just now");
    expect(formatRelativeTime(new Date(now - 5 * 60_000), now)).toBe("5m ago");
    expect(formatRelativeTime(new Date(now - 3 * 3_600_000), now)).toBe("3h ago");
    expect(formatRelativeTime(new Date(now - 2 * 86_400_000), now)).toBe("2d ago");
    expect(formatRelativeTime(new Date(now + 15 * 60_000), now)).toBe("in 15m");
    expect(formatRelativeTime(new Date(now + 5 * 3_600_000), now)).toBe("in 5h");
    expect(formatRelativeTime(new Date(now - 20 * 86_400_000), now)).toBe("Dec 3, 2026");
    expect(formatRelativeTime(null, now)).toBe("—");
  });

  it("formats SLA countdowns", () => {
    expect(formatTimeUntil(new Date(now + 2 * 86_400_000), now)).toBe("due in 2d");
    expect(formatTimeUntil(new Date(now - 3 * 3_600_000), now)).toBe("overdue by 3h");
    expect(formatTimeUntil(new Date(now - 30_000), now)).toBe("overdue");
    expect(formatTimeUntil(null, now)).toBe("—");
  });

  it("formats numbers, CVSS, hours and percentages", () => {
    expect(formatNumber(1234567)).toBe("1,234,567");
    expect(formatNumber(null)).toBe("—");
    expect(formatCvss(9.8)).toBe("9.8");
    expect(formatCvss(7)).toBe("7.0");
    expect(formatCvss(undefined)).toBe("—");
    expect(formatHours(18.25)).toBe("18.3 h");
    expect(formatHours(null)).toBe("—");
    expect(percentage(1, 4)).toBe(25);
    expect(percentage(3, 0)).toBe(0);
  });

  it("exposes a transition matrix identical to the backend state machine", () => {
    expect(ALLOWED_TRANSITIONS).toEqual({
      open: ["triaged", "in_progress", "mitigated", "accepted_risk"],
      triaged: ["in_progress", "mitigated", "accepted_risk"],
      in_progress: ["triaged", "mitigated", "accepted_risk"],
      mitigated: ["open"],
      accepted_risk: ["open", "mitigated"],
    });
    for (const state of FINDING_STATES) {
      expect(nextStates(state)).not.toContain(state);
      expect(nextStates(state).length).toBeGreaterThan(0);
    }
  });

  it("exposes OWASP 2025 metadata matching the backend mapping", () => {
    expect(OWASP_CATEGORIES).toHaveLength(10);
    expect(owaspShortLabel("A05")).toBe("Injection");
    expect(owaspShortLabel("a03")).toBe("Supply Chain Failures");
    expect(owaspFullLabel("A10")).toBe("A10:2025 - Mishandling of Exceptional Conditions");
    expect(owaspShortLabel("unknown")).toBe("unknown");
  });

  it("exposes alert rule metadata and severity ordering", () => {
    expect(ALERT_RULES.map((rule) => rule.id)).toEqual(["R1", "R2", "R3", "R4"]);
    expect(alertRuleName("R1")).toBe("Brute Force");
    expect(alertRuleName("R2")).toBe("Impossible Travel");
    expect(alertRuleName("R3")).toBe("Off-Hours Privilege Change");
    expect(alertRuleName("R4")).toBe("Rate Anomaly");
    expect(alertRuleDescription("R2")).toContain("two countries");
    expect(alertRuleName(null)).toBe("—");
    expect(SEVERITY_ORDER).toEqual(["critical", "high", "medium", "low", "info"]);
  });

  it("provides small string utilities", () => {
    expect(shortHash("abcdef0123456789", 12)).toBe("abcdef012345…");
    expect(shortHash("abc")).toBe("abc");
    expect(shortHash(null)).toBe("—");
    expect(titleCase("in_progress")).toBe("In Progress");
    expect(titleCase("accepted-risk")).toBe("Accepted Risk");
    expect(truncate("hello world", 8)).toBe("hello w…");
    expect(truncate("short", 10)).toBe("short");
    expect(parseCommaList("CWE-89, 79, CWE-89 , ")).toEqual(["CWE-89", "79"]);
  });
});
