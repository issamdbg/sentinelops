/**
 * Role-based access helpers. These mirror the backend RBAC matrix
 * (`require_role(...)` in the FastAPI routers) and are used only to hide or
 * disable UI affordances — the API remains the source of truth and enforces
 * every rule server-side.
 *
 *   viewer  — read-only across assets, findings, alerts, stats
 *   analyst — viewer + assets/findings/alerts/imports mutations
 *   admin   — analyst + users, audit trail, finding deletion
 */

import type { Role } from "./types";

export type RoleLike = Role | string | null | undefined;

export function normalizeRole(role: RoleLike): Role | null {
  if (typeof role !== "string") return null;
  const normalized = role.trim().toLowerCase();
  if (normalized === "admin" || normalized === "analyst" || normalized === "viewer") {
    return normalized;
  }
  return null;
}

export function isAdmin(role: RoleLike): boolean {
  return normalizeRole(role) === "admin";
}

export function isAnalyst(role: RoleLike): boolean {
  return normalizeRole(role) === "analyst";
}

export function isViewer(role: RoleLike): boolean {
  return normalizeRole(role) === "viewer";
}

/** Create/edit/soft-delete assets and rotate/revoke asset API keys. */
export function canManageAssets(role: RoleLike): boolean {
  return isAdmin(role) || isAnalyst(role);
}

/** Create findings, transition finding state, run imports. */
export function canManageFindings(role: RoleLike): boolean {
  return isAdmin(role) || isAnalyst(role);
}

/** Acknowledge detection alerts. */
export function canAcknowledgeAlerts(role: RoleLike): boolean {
  return isAdmin(role) || isAnalyst(role);
}

/** Only administrators can hard-delete findings. */
export function canDeleteFindings(role: RoleLike): boolean {
  return isAdmin(role);
}

/** User administration endpoints (`/users`) are admin-only. */
export function canManageUsers(role: RoleLike): boolean {
  return isAdmin(role);
}

/** Audit trail listing, chain verification and export are admin-only. */
export function canViewAudit(role: RoleLike): boolean {
  return isAdmin(role);
}

export const ROLE_LABELS: Record<Role, string> = {
  admin: "Admin",
  analyst: "Analyst",
  viewer: "Viewer",
};
