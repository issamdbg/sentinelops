"use client";

import { useEffect, useState, type ReactNode } from "react";
import { usePathname, useRouter } from "next/navigation";
import { ShieldCheck } from "lucide-react";

import { useAuth } from "@/lib/auth-context";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { Spinner } from "./Feedback";

function BootScreen({ label }: { label: string }) {
  return (
    <div className="grid-glow flex min-h-screen flex-col items-center justify-center gap-4 bg-slate-950 px-6 text-center">
      <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-cyan-500 shadow-xl shadow-indigo-950/60">
        <ShieldCheck className="h-6 w-6 text-white" aria-hidden="true" />
      </span>
      <div>
        <p className="text-sm font-semibold tracking-tight text-slate-100">SentinelOps</p>
        <div className="mt-2 flex items-center justify-center text-slate-400">
          <Spinner label={label} />
        </div>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  // Close the mobile sidebar when the route changes. Adjusting state during
  // render (guarded by a comparison) is the recommended alternative to a
  // setState-in-effect cascade for prop/route-derived resets.
  const [prevPathname, setPrevPathname] = useState(pathname);
  if (pathname !== prevPathname) {
    setPrevPathname(pathname);
    if (sidebarOpen) setSidebarOpen(false);
  }

  useEffect(() => {
    if (!loading && !user) {
      const next = pathname && pathname !== "/login" ? `?next=${encodeURIComponent(pathname)}` : "";
      router.replace(`/login${next}`);
    }
  }, [loading, user, pathname, router]);

  useEffect(() => {
    if (!sidebarOpen) return;
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSidebarOpen(false);
    };
    document.addEventListener("keydown", handleKey);
    return () => document.removeEventListener("keydown", handleKey);
  }, [sidebarOpen]);

  if (loading) return <BootScreen label="Restoring your session…" />;
  if (!user) return <BootScreen label="Redirecting to sign in…" />;

  return (
    <div className="min-h-screen bg-slate-950">
      <a
        href="#main-content"
        className="sr-only z-[100] rounded-lg bg-indigo-500 px-3 py-2 text-sm font-medium text-white focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} role={user.role} />
      <div className="lg:pl-64">
        <Topbar onOpenSidebar={() => setSidebarOpen(true)} user={user} />
        <main
          id="main-content"
          className="grid-glow min-h-[calc(100vh-4rem)] px-4 py-6 sm:px-6 lg:px-8"
        >
          <div className="mx-auto w-full max-w-7xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
