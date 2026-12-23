import { describe, expect, it } from "vitest";
import {
  canAcknowledgeAlerts,
  canDeleteFindings,
  canManageAssets,
  canManageFindings,
  canManageUsers,
  canViewAudit,
  isAdmin,
  isAnalyst,
  isViewer,
  normalizeRole,
} from "@/lib/roles";

describe("role helpers", () => {
  it("normalizes roles and rejects unknown values", () => {
    expect(normalizeRole(" Admin ")).toBe("admin");
    expect(normalizeRole("ANALYST")).toBe("analyst");
    expect(normalizeRole("viewer")).toBe("viewer");
    expect(normalizeRole("auditor")).toBeNull();
    expect(normalizeRole(null)).toBeNull();
    expect(normalizeRole(undefined)).toBeNull();
  });

  it("identifies each role exactly once", () => {
    expect(isAdmin("admin")).toBe(true);
    expect(isAnalyst("admin")).toBe(false);
    expect(isViewer("admin")).toBe(false);
    expect(isAnalyst("analyst")).toBe(true);
    expect(isAdmin("analyst")).toBe(false);
    expect(isViewer("viewer")).toBe(true);
    expect(isAdmin("viewer")).toBe(false);
  });

  it("grants viewers no mutating capabilities", () => {
    expect(canManageAssets("viewer")).toBe(false);
    expect(canManageFindings("viewer")).toBe(false);
    expect(canAcknowledgeAlerts("viewer")).toBe(false);
    expect(canDeleteFindings("viewer")).toBe(false);
    expect(canManageUsers("viewer")).toBe(false);
    expect(canViewAudit("viewer")).toBe(false);
  });

  it("grants analysts assets, findings, alerts and imports but not admin areas", () => {
    expect(canManageAssets("analyst")).toBe(true);
    expect(canManageFindings("analyst")).toBe(true);
    expect(canAcknowledgeAlerts("analyst")).toBe(true);
    expect(canDeleteFindings("analyst")).toBe(false);
    expect(canManageUsers("analyst")).toBe(false);
    expect(canViewAudit("analyst")).toBe(false);
  });

  it("grants admins everything", () => {
    expect(canManageAssets("admin")).toBe(true);
    expect(canManageFindings("admin")).toBe(true);
    expect(canAcknowledgeAlerts("admin")).toBe(true);
    expect(canDeleteFindings("admin")).toBe(true);
    expect(canManageUsers("admin")).toBe(true);
    expect(canViewAudit("admin")).toBe(true);
  });

  it("fails closed for missing or unknown roles", () => {
    for (const role of [null, undefined, "", "superuser"]) {
      expect(canManageAssets(role)).toBe(false);
      expect(canManageFindings(role)).toBe(false);
      expect(canAcknowledgeAlerts(role)).toBe(false);
      expect(canDeleteFindings(role)).toBe(false);
      expect(canManageUsers(role)).toBe(false);
      expect(canViewAudit(role)).toBe(false);
    }
  });
});
