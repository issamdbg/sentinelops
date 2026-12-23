import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const SESSION_COOKIE = "so_session";

const PROTECTED_PREFIXES = [
  "/dashboard",
  "/findings",
  "/assets",
  "/alerts",
  "/audit",
  "/settings",
];

function isProtected(pathname: string): boolean {
  if (pathname === "/") return true;
  return PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

/**
 * Lightweight edge guard based on the non-secret `so_session` marker cookie.
 * The cookie is set by the browser after a successful login/refresh and cleared on
 * logout or refresh failure. It is NOT an authorization mechanism: the API still
 * validates the JWT on every request. Its only purpose is avoiding a flash of
 * protected UI for logged-out visitors.
 */
export function proxy(request: NextRequest): NextResponse {
  const { pathname, search } = request.nextUrl;
  const hasSession = request.cookies.get(SESSION_COOKIE)?.value === "1";

  if (pathname === "/login") {
    if (hasSession) {
      return NextResponse.redirect(new URL("/dashboard", request.url));
    }
    return NextResponse.next();
  }

  if (pathname === "/") {
    return NextResponse.redirect(new URL(hasSession ? "/dashboard" : "/login", request.url));
  }

  if (isProtected(pathname) && !hasSession) {
    const loginUrl = new URL("/login", request.url);
    const next = `${pathname}${search}`;
    if (next.startsWith("/") && !next.startsWith("//")) {
      loginUrl.searchParams.set("next", next);
    }
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.next();
}

export default proxy;

export const config = {
  matcher: ["/((?!api|_next/static|_next/image|favicon.ico|robots.txt|sitemap.xml|.*\\..*).*)"],
};
