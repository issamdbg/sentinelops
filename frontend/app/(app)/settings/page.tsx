"use client";

import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Laptop,
  LogOut,
  MonitorSmartphone,
  RefreshCw,
  ShieldCheck,
  UserRound,
} from "lucide-react";

import { Badge, RoleBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EmptyState, ErrorBanner } from "@/components/Feedback";
import { PageHeader } from "@/components/PageHeader";
import { Skeleton } from "@/components/Skeleton";
import { TBody, TD, TH, THead, TR, Table } from "@/components/Table";
import { useToast } from "@/components/Toast";
import { apiFetch, describeApiError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import type { SessionRead, User } from "@/lib/types";

import { MfaSection } from "./MfaSection";

function initialsOf(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "U";
  return parts
    .slice(0, 2)
    .map((part) => part.charAt(0).toUpperCase())
    .join("");
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{label}</dt>
      <dd className="mt-1 break-words text-sm text-slate-200">{children}</dd>
    </div>
  );
}

function ProfileSkeleton() {
  return (
    <div className="panel p-5 sm:p-6" aria-hidden="true">
      <Skeleton className="h-5 w-32" />
      <div className="mt-5 flex items-center gap-4">
        <Skeleton className="h-16 w-16 rounded-2xl" />
        <div className="space-y-2">
          <Skeleton className="h-4 w-40" />
          <Skeleton className="h-3 w-56" />
        </div>
      </div>
      <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {Array.from({ length: 8 }).map((_, index) => (
          <div key={index} className="space-y-2">
            <Skeleton className="h-3 w-20" />
            <Skeleton className="h-4 w-32" />
          </div>
        ))}
      </div>
    </div>
  );
}

export default function SettingsPage() {
  const { user, refreshUser, logout, logoutAll } = useAuth();
  const { toast } = useToast();

  // Profile
  const [profile, setProfile] = useState<User | null>(null);
  const [profileLoading, setProfileLoading] = useState(true);
  const [profileError, setProfileError] = useState<string | null>(null);

  // Sessions
  const [sessions, setSessions] = useState<SessionRead[] | null>(null);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState<string | null>(null);

  // Session controls
  const [loggingOut, setLoggingOut] = useState(false);
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false);
  const [loggingAll, setLoggingAll] = useState(false);

  const fetchProfile = useCallback(async () => {
    try {
      const fresh = await refreshUser();
      setProfile(fresh);
      setProfileError(null);
    } catch (caught) {
      setProfileError(describeApiError(caught));
    }
  }, [refreshUser]);

  const fetchSessions = useCallback(async () => {
    try {
      const list = await apiFetch<SessionRead[]>("/auth/sessions");
      setSessions(Array.isArray(list) ? list : []);
      setSessionsError(null);
    } catch (caught) {
      setSessionsError(describeApiError(caught));
    }
  }, []);

  const loadProfile = useCallback(async () => {
    setProfileLoading(true);
    await fetchProfile();
    setProfileLoading(false);
  }, [fetchProfile]);

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true);
    await fetchSessions();
    setSessionsLoading(false);
  }, [fetchSessions]);

  useEffect(() => {
    let active = true;
    void (async () => {
      await fetchProfile();
      if (active) setProfileLoading(false);
      await fetchSessions();
      if (active) setSessionsLoading(false);
    })();
    return () => {
      active = false;
    };
  }, [fetchProfile, fetchSessions]);

  const shownProfile = profile ?? user;

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logout();
    } finally {
      setLoggingOut(false);
    }
  };

  const handleLogoutAll = async () => {
    if (loggingAll) return;
    setLoggingAll(true);
    try {
      await logoutAll();
    } catch (caught) {
      toast({
        title: "Could not log out all sessions",
        message: describeApiError(caught),
        tone: "error",
      });
      setConfirmLogoutAll(false);
    } finally {
      setLoggingAll(false);
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Account"
        title="Settings"
        description="Review your profile, manage two-factor authentication and control every active session for your account."
      />

      <div className="space-y-6">
        {/* Profile */}
        {profileLoading && !shownProfile ? (
          <ProfileSkeleton />
        ) : shownProfile ? (
          <section className="panel p-5 sm:p-6" aria-labelledby="profile-heading">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
                  <UserRound className="h-5 w-5" aria-hidden="true" />
                </span>
                <div>
                  <h2 id="profile-heading" className="text-base font-semibold text-slate-100">
                    Profile
                  </h2>
                  <p className="mt-0.5 text-sm text-slate-400">
                    Account details returned by <code className="font-mono text-xs text-slate-300">/auth/me</code>.
                  </p>
                </div>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => void loadProfile()}
                loading={profileLoading}
                aria-label="Refresh profile"
              >
                {!profileLoading ? <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> : null}
                Refresh
              </Button>
            </div>

            {profileError ? (
              <ErrorBanner
                className="mt-4"
                title="Could not refresh profile"
                message={profileError}
                onRetry={() => void loadProfile()}
                onDismiss={() => setProfileError(null)}
              />
            ) : null}

            <div className="mt-5 flex flex-col gap-4 border-b border-slate-800/70 pb-5 sm:flex-row sm:items-center">
              <span
                className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border border-indigo-500/30 bg-gradient-to-br from-indigo-500/25 to-cyan-500/20 text-xl font-semibold text-indigo-100"
                aria-hidden="true"
              >
                {initialsOf(shownProfile.full_name || shownProfile.email)}
              </span>
              <div className="min-w-0">
                <p className="truncate text-lg font-semibold text-slate-50">
                  {shownProfile.full_name || "Unnamed user"}
                </p>
                <p className="truncate text-sm text-slate-400">{shownProfile.email}</p>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <RoleBadge role={shownProfile.role} />
                  <Badge tone={shownProfile.is_active ? "success" : "danger"} dot>
                    {shownProfile.is_active ? "Active" : "Inactive"}
                  </Badge>
                  <Badge tone={shownProfile.totp_enabled ? "cyan" : "neutral"} dot>
                    {shownProfile.totp_enabled ? "MFA enabled" : "MFA disabled"}
                  </Badge>
                </div>
              </div>
            </div>

            <dl className="mt-5 grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">
              <Detail label="Full name">{shownProfile.full_name || "—"}</Detail>
              <Detail label="Email address">{shownProfile.email}</Detail>
              <Detail label="Role">
                <span className="capitalize">{shownProfile.role}</span>
              </Detail>
              <Detail label="Account status">
                {shownProfile.is_active ? "Active" : "Inactive"}
              </Detail>
              <Detail label="Two-factor authentication">
                {shownProfile.totp_enabled ? "Enabled (TOTP)" : "Not enrolled"}
              </Detail>
              <Detail label="Member since">{formatDateTime(shownProfile.created_at)}</Detail>
              <div className="sm:col-span-2">
                <Detail label="User ID">
                  <code className="break-all font-mono text-xs text-slate-400">
                    {shownProfile.id}
                  </code>
                </Detail>
              </div>
            </dl>
          </section>
        ) : (
          <ErrorBanner
            title="Profile unavailable"
            message={profileError ?? "Your profile could not be loaded."}
            onRetry={() => void loadProfile()}
          />
        )}

        {/* MFA */}
        {shownProfile ? (
          <MfaSection profile={shownProfile} onProfileChanged={loadProfile} />
        ) : null}

        {/* Sessions */}
        <section aria-labelledby="sessions-heading">
          <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2
                id="sessions-heading"
                className="flex items-center gap-2 text-base font-semibold text-slate-100"
              >
                <MonitorSmartphone className="h-5 w-5 text-cyan-300" aria-hidden="true" />
                Active sessions
              </h2>
              <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
                Unexpired sessions for your account. “Current” marks the most recently created
                session; revoke everything at once with “Log out all sessions” below.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {sessions ? (
                <Badge tone="neutral">
                  {sessions.length} active {sessions.length === 1 ? "session" : "sessions"}
                </Badge>
              ) : null}
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadSessions()}
                loading={sessionsLoading}
              >
                {!sessionsLoading ? <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> : null}
                Refresh
              </Button>
            </div>
          </div>

          {sessionsLoading && !sessions ? (
            <div className="panel divide-y divide-slate-800/60" aria-hidden="true">
              {Array.from({ length: 3 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-4 py-4">
                  <Skeleton className="h-9 w-9 rounded-lg" />
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-2/5" />
                    <Skeleton className="h-3 w-1/4" />
                  </div>
                  <Skeleton className="h-6 w-24 rounded-md" />
                </div>
              ))}
            </div>
          ) : sessionsError ? (
            <ErrorBanner
              title="Could not load sessions"
              message={sessionsError}
              onRetry={() => void loadSessions()}
            />
          ) : !sessions || sessions.length === 0 ? (
            <div className="panel">
              <EmptyState
                icon={<Laptop className="h-5 w-5" aria-hidden="true" />}
                title="No active sessions"
                description="New sessions will appear here as you sign in from browsers and devices."
              />
            </div>
          ) : (
            <Table>
              <THead>
                <tr>
                  <TH>Device / client</TH>
                  <TH>IP address</TH>
                  <TH>Created</TH>
                  <TH>Expires</TH>
                  <TH align="right">Status</TH>
                </tr>
              </THead>
              <TBody>
                {sessions.map((session) => (
                  <TR key={session.id} className={session.current ? "bg-indigo-500/[0.04]" : ""}>
                    <TD className="max-w-[22rem]">
                      <div className="flex items-start gap-2.5">
                        <span
                          className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
                            session.current
                              ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-300"
                              : "border-slate-700/80 bg-slate-900/60 text-slate-400"
                          }`}
                        >
                          <Laptop className="h-4 w-4" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <p
                            className="truncate text-xs font-medium text-slate-200"
                            title={session.user_agent ?? "Unknown client"}
                          >
                            {session.user_agent || "Unknown client"}
                          </p>
                          <p className="mt-0.5 font-mono text-[10px] text-slate-500">
                            {session.id}
                          </p>
                        </div>
                      </div>
                    </TD>
                    <TD>
                      <span className="font-mono text-xs text-slate-300">
                        {session.ip ?? "—"}
                      </span>
                    </TD>
                    <TD>
                      <span
                        className="flex items-center gap-1.5 whitespace-nowrap text-xs text-slate-300"
                        title={formatDateTime(session.created_at, true)}
                      >
                        <Clock className="h-3 w-3 text-slate-500" aria-hidden="true" />
                        {formatDateTime(session.created_at)}
                      </span>
                    </TD>
                    <TD>
                      <span
                        className="whitespace-nowrap text-xs text-slate-300"
                        title={formatDateTime(session.expires_at, true)}
                      >
                        {formatDateTime(session.expires_at)}
                      </span>
                      <span className="mt-0.5 block text-[11px] text-slate-500">
                        {formatRelativeTime(session.expires_at)}
                      </span>
                    </TD>
                    <TD align="right">
                      {session.current ? (
                        <Badge tone="success" dot>
                          Current
                        </Badge>
                      ) : (
                        <Badge tone="neutral" dot>
                          Active
                        </Badge>
                      )}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </section>

        {/* Session controls */}
        <section className="panel p-5 sm:p-6" aria-labelledby="controls-heading">
          <div className="flex items-start gap-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-300">
              <LogOut className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <h2 id="controls-heading" className="text-base font-semibold text-slate-100">
                Session controls
              </h2>
              <p className="mt-0.5 max-w-2xl text-sm leading-relaxed text-slate-400">
                Sign out of this browser, or revoke every session and refresh token tied to your
                account. Logging out all sessions also clears local tokens and returns you to the
                sign-in screen.
              </p>
            </div>
          </div>
          <div className="mt-5 flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => void handleLogout()} loading={loggingOut}>
              {!loggingOut ? <LogOut className="h-4 w-4" aria-hidden="true" /> : null}
              {loggingOut ? "Logging out…" : "Log out"}
            </Button>
            <Button
              variant="dangerOutline"
              onClick={() => setConfirmLogoutAll(true)}
              disabled={loggingOut}
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Log out all sessions
            </Button>
          </div>
          <p className="mt-3 flex items-start gap-1.5 text-xs leading-relaxed text-slate-500">
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-600" aria-hidden="true" />
            Both actions are recorded in the audit trail. Logging out of this browser only ends the
            current session; other devices stay signed in.
          </p>
        </section>
      </div>

      <ConfirmDialog
        open={confirmLogoutAll}
        title="Log out all sessions?"
        description={
          <>
            Every active session and refresh token for{" "}
            <span className="font-medium text-slate-100">{shownProfile?.email ?? "your account"}</span>{" "}
            will be revoked, including this one. You will be returned to the sign-in screen and
            must authenticate again on every device. This cannot be undone.
          </>
        }
        confirmLabel="Log out all sessions"
        loading={loggingAll}
        onConfirm={() => void handleLogoutAll()}
        onClose={() => {
          if (!loggingAll) setConfirmLogoutAll(false);
        }}
      />
    </>
  );
}
