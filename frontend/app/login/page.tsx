import { Suspense } from "react";
import type { Metadata } from "next";

import LoginView, { LoginFallback } from "./LoginView";

export const metadata: Metadata = {
  title: "Sign in",
  description: "Sign in to the SentinelOps security posture console.",
};

export default function LoginPage() {
  return (
    <Suspense fallback={<LoginFallback />}>
      <LoginView />
    </Suspense>
  );
}
