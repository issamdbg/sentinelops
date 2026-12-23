"use client";

import { useState } from "react";
import { usePathname } from "next/navigation";
import { LogOut, Menu, ShieldCheck } from "lucide-react";

import { useAuth } from "@/lib/auth-context";
import type { User } from "@/lib/types";
import { RoleBadge } from "./Badge";

const SECTION_TITLES: Array<[string, string]> = [
  ["/dashboard", "Dashboard"],
  ["/findings", "Findings"],
  ["/assets", "Assets"],
  ["/alerts", "Alerts"],
  ["/audit", "Audit Trail"],
  ["/settings", "Settings"],
];

function sectionTitle(pathname: string): string {
  const match = SECTION_TITLES.find(
    ([prefix]) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
  return match ? match[1] : "SentinelOps";
}

export function Topbar({
  onOpenSidebar,
  user,
}: {
  onOpenSidebar: () => void;
  user: User;
}) {
  const pathname = usePathname();
  const { logout } = useAuth();
  const [signingOut, setSigningOut] = useState(false);

  const initials = (user.full_name || user.email || "?")
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part.charAt(0).toUpperCase())
    .join("");

  const handleLogout = async () => {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await logout();
    } finally {
      setSigningOut(false);
    }
  };

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-slate-800/80 bg-slate-950/80 px-4 backdrop-blur-md sm:px-6">
      <button
        type="button"
        onClick={onOpenSidebar}
        aria-label="Open navigation menu"
        aria-controls="primary-navigation"
        className="rounded-lg border border-slate-800 bg-slate-900/60 p-2 text-slate-300 transition-colors hover:border-slate-700 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 lg:hidden"
      >
        <Menu className="h-4 w-4" aria-hidden="true" />
      </button>

      <div className="flex min-w-0 items-center gap-2 lg:hidden">
        <ShieldCheck className="h-4 w-4 shrink-0 text-indigo-400" aria-hidden="true" />
        <span className="truncate text-sm font-semibold text-slate-100">SentinelOps</span>
      </div>
      <div className="hidden min-w-0 lg:block">
        <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-500">
          SentinelOps Console
        </p>
        <p className="truncate text-sm font-medium text-slate-200">{sectionTitle(pathname)}</p>
      </div>

      <div className="ml-auto flex items-center gap-2 sm:gap-3">
        <div className="hidden h-8 w-px bg-slate-800 sm:block" aria-hidden="true" />
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className="hidden h-8 w-8 shrink-0 items-center justify-center rounded-full border border-indigo-500/30 bg-indigo-500/10 text-[11px] font-semibold text-indigo-200 sm:flex"
            aria-hidden="true"
          >
            {initials || "SO"}
          </span>
          <div className="min-w-0 text-right sm:text-left">
            <p
              className="max-w-[8.5rem] truncate text-xs font-medium text-slate-200 sm:max-w-[13rem]"
              title={user.email}
            >
              {user.email}
            </p>
            <div className="mt-0.5 hidden sm:block">
              <RoleBadge role={user.role} />
            </div>
          </div>
          <div className="sm:hidden">
            <RoleBadge role={user.role} />
          </div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          disabled={signingOut}
          className="inline-flex h-9 items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/60 px-2.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 disabled:opacity-50"
          aria-label="Sign out"
        >
          <LogOut className="h-4 w-4" aria-hidden="true" />
          <span className="hidden md:inline">{signingOut ? "Signing out…" : "Sign out"}</span>
        </button>
      </div>
    </header>
  );
}
