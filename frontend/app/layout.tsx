import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

import "./globals.css";
import { AuthProvider } from "@/lib/auth-context";
import { ToastProvider } from "@/components/Toast";

export const metadata: Metadata = {
  title: {
    default: "SentinelOps · Security Posture Console",
    template: "%s · SentinelOps",
  },
  description:
    "SentinelOps is a defensive security posture management console for asset inventory, vulnerability triage, alert tracking and tamper-evident audit review.",
  applicationName: "SentinelOps",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  themeColor: "#020617",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 font-sans text-slate-100 antialiased">
        <AuthProvider>
          <ToastProvider>{children}</ToastProvider>
        </AuthProvider>
      </body>
    </html>
  );
}
