"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  BellRing,
  Bug,
  LayoutDashboard,
  ScrollText,
  Server,
  Settings,
  ShieldCheck,
  X,
  type LucideIcon,
} from "lucide-react";

import { canViewAudit, isViewer } from "@/lib/roles";

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

interface NavSection {
  title: string;
  items: NavItem[];
}

const NAV_SECTIONS: NavSection[] = [
  {
    title: "Overview",
    items: [{ href: "/dashboard", label: "Dashboard", icon: LayoutDashboard }],
  },
  {
    title: "Security Operations",
    items: [
      { href: "/findings", label: "Findings", icon: Bug },
      { href: "/assets", label: "Assets", icon: Server },
      { href: "/alerts", label: "Alerts", icon: BellRing },
    ],
  },
  {
    title: "Account & Governance",
    items: [
      { href: "/audit", label: "Audit Trail", icon: ScrollText, adminOnly: true },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

function isActive(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function Sidebar({
  open,
  onClose,
  role,
}: {
  open: boolean;
  onClose: () => void;
  role: string;
}) {
  const pathname = usePathname();

  return (
    <>
      {open ? (
        <div
          className="animate-fade-in fixed inset-0 z-40 bg-slate-950/75 backdrop-blur-sm lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      ) : null}
      <aside
        aria-label="Primary navigation"
        className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-slate-800/80 bg-slate-950/95 transition-transform duration-200 ease-out lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-3 border-b border-slate-800/80 px-5">
          <Link
            href="/dashboard"
            className="group flex min-w-0 items-center gap-3 rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
          >
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 to-cyan-500 shadow-lg shadow-indigo-950/60">
              <ShieldCheck className="h-5 w-5 text-white" aria-hidden="true" />
            </span>
            <span className="min-w-0">
              <span className="block truncate text-sm font-semibold tracking-tight text-slate-50">
                SentinelOps
              </span>
              <span className="block text-[11px] font-medium uppercase tracking-[0.14em] text-slate-500">
                Security Console
              </span>
            </span>
          </Link>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close navigation"
            className="ml-auto rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
          {NAV_SECTIONS.map((section) => {
            const items = section.items.filter((item) => !item.adminOnly || canViewAudit(role));
            if (items.length === 0) return null;
            return (
              <div key={section.title}>
                <p className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                  {section.title}
                </p>
                <ul className="space-y-1">
                  {items.map((item) => {
                    const active = isActive(pathname, item.href);
                    const Icon = item.icon;
                    return (
                      <li key={item.href}>
                        <Link
                          href={item.href}
                          aria-current={active ? "page" : undefined}
                          className={`group relative flex items-center gap-3 rounded-lg border px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 ${
                            active
                              ? "border-indigo-500/25 bg-indigo-500/10 text-indigo-100"
                              : "border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                          }`}
                        >
                          {active ? (
                            <span
                              className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-indigo-400"
                              aria-hidden="true"
                            />
                          ) : null}
                          <Icon
                            className={`h-4 w-4 shrink-0 ${
                              active ? "text-indigo-300" : "text-slate-500 group-hover:text-slate-300"
                            }`}
                            aria-hidden="true"
                          />
                          <span className="truncate">{item.label}</span>
                          {item.adminOnly ? (
                            <span className="ml-auto rounded border border-slate-700/80 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-slate-400">
                              Admin
                            </span>
                          ) : null}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 px-4 py-4">
          {isViewer(role) ? (
            <p className="mb-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-[11px] leading-relaxed text-slate-400">
              Read-only session. Mutating actions are hidden for the viewer role.
            </p>
          ) : null}
          <p className="flex items-center justify-between text-[11px] text-slate-500">
            <span>Defensive posture platform</span>
            <span className="rounded border border-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
              v1.0
            </span>
          </p>
        </div>
      </aside>
    </>
  );
}
