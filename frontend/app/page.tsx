import { redirect } from "next/navigation";

/** Fallback for the root route; `proxy.ts` normally handles this redirect. */
export default function HomePage(): never {
  redirect("/dashboard");
}
