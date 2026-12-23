import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  REFRESH_TOKEN_STORAGE_KEY,
  apiFetch,
  buildUrl,
  clearAuth,
  describeApiError,
  filenameFromContentDisposition,
  getAccessToken,
  getRefreshToken,
  refreshAccessToken,
  setAccessToken,
  setTokens,
  subscribeAuthEvents,
  type AuthEvent,
} from "@/lib/api-client";
import type { TokenResponse, User } from "@/lib/types";

class MemoryStorage {
  private data = new Map<string, string>();
  getItem(key: string): string | null {
    return this.data.has(key) ? (this.data.get(key) as string) : null;
  }
  setItem(key: string, value: string): void {
    this.data.set(key, String(value));
  }
  removeItem(key: string): void {
    this.data.delete(key);
  }
  clear(): void {
    this.data.clear();
  }
  key(index: number): string | null {
    return Array.from(this.data.keys())[index] ?? null;
  }
  get length(): number {
    return this.data.size;
  }
}

function makeUser(): User {
  return {
    id: "user-1",
    email: "analyst@sentinelops.dev",
    full_name: "Test Analyst",
    role: "analyst",
    is_active: true,
    totp_enabled: false,
    created_at: "2026-12-01T00:00:00Z",
  };
}

function makeTokens(overrides: Partial<TokenResponse> = {}): TokenResponse {
  return {
    access_token: "old-access",
    refresh_token: "old-refresh",
    token_type: "bearer",
    expires_in: 900,
    user: makeUser(),
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function headerOf(init: RequestInit | undefined, name: string): string | null {
  return new Headers(init?.headers).get(name);
}

describe("api-client", () => {
  let storage: MemoryStorage;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    storage = new MemoryStorage();
    vi.stubGlobal("localStorage", storage);
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    process.env.NEXT_PUBLIC_API_URL = "http://api.test";
    clearAuth();
  });

  afterEach(() => {
    clearAuth();
    setAccessToken(null);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    delete process.env.NEXT_PUBLIC_API_URL;
  });

  it("builds API URLs with query strings, skipping empty values", () => {
    expect(buildUrl("/findings")).toBe("http://api.test/api/v1/findings");
    expect(
      buildUrl("/findings", { page: 2, overdue: true, severity: "", state: undefined, q: null }),
    ).toBe("http://api.test/api/v1/findings?page=2&overdue=true");
    expect(buildUrl("https://example.test/x", { a: "1" })).toBe("https://example.test/x?a=1");
  });

  it("attaches the bearer token and parses JSON responses", async () => {
    setTokens(makeTokens({ access_token: "live-token" }));
    fetchMock.mockResolvedValueOnce(jsonResponse({ items: [], total: 0 }));

    const result = await apiFetch<{ total: number }>("/findings", {
      query: { page: 1, severity: "high" },
    });

    expect(result.total).toBe(0);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("http://api.test/api/v1/findings?page=1&severity=high");
    expect(headerOf(init, "authorization")).toBe("Bearer live-token");
    expect(init.method).toBe("GET");
  });

  it("does not attach authorization on public auth requests", async () => {
    setTokens(makeTokens({ access_token: "live-token" }));
    fetchMock.mockResolvedValueOnce(jsonResponse({ access_token: "a" }));

    await apiFetch("/auth/refresh", {
      method: "POST",
      body: { refresh_token: "r" },
      auth: false,
      retryOn401: false,
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(headerOf(init, "authorization")).toBeNull();
    expect(headerOf(init, "content-type")).toBe("application/json");
    expect(init.body).toBe(JSON.stringify({ refresh_token: "r" }));
  });

  it("coalesces concurrent 401s into exactly one refresh and retries each request", async () => {
    setTokens(makeTokens());

    let refreshCalls = 0;
    let refreshedSignalResolve: (() => void) | null = null;
    const refreshedSignal = new Promise<void>((resolve) => {
      refreshedSignalResolve = resolve;
    });
    const events: AuthEvent[] = [];
    const unsubscribe = subscribeAuthEvents((event) => {
      events.push(event);
      if (
        event.type === "tokens" &&
        event.tokens.access_token === "new-access" &&
        refreshedSignalResolve
      ) {
        refreshedSignalResolve();
      }
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = headerOf(init, "authorization");

      if (url.endsWith("/auth/refresh")) {
        refreshCalls += 1;
        const body = JSON.parse(String(init?.body)) as { refresh_token: string };
        expect(body.refresh_token).toBe("old-refresh");
        // Small async delay so all concurrent callers join the same in-flight promise.
        await new Promise((resolve) => setTimeout(resolve, 5));
        return jsonResponse(
          makeTokens({ access_token: "new-access", refresh_token: "new-refresh" }),
        );
      }

      if (auth === "Bearer new-access") {
        return jsonResponse({ ok: true, url });
      }
      if (auth === "Bearer old-access") {
        // The third request receives its 401 only AFTER the refresh completed,
        // proving the stale-token path does not trigger a second refresh.
        if (url.includes("slow=1")) await refreshedSignal;
        return jsonResponse({ detail: "access token expired" }, 401);
      }
      return jsonResponse({ detail: "not authenticated" }, 401);
    });

    const [a, b, c] = await Promise.all([
      apiFetch<{ ok: boolean }>("/findings", { query: { n: 1 } }),
      apiFetch<{ ok: boolean }>("/assets", { query: { n: 2 } }),
      apiFetch<{ ok: boolean }>("/alerts", { query: { n: 3, slow: 1 } }),
    ]);

    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    expect(c.ok).toBe(true);
    expect(refreshCalls).toBe(1);
    expect(getAccessToken()).toBe("new-access");
    expect(getRefreshToken()).toBe("new-refresh");
    expect(storage.getItem(REFRESH_TOKEN_STORAGE_KEY)).toBe("new-refresh");
    expect(events.filter((event) => event.type === "tokens" && event.tokens.access_token === "new-access")).toHaveLength(1);

    const retried = fetchMock.mock.calls.filter(
      ([, init]) => headerOf(init as RequestInit, "authorization") === "Bearer new-access",
    );
    expect(retried).toHaveLength(3); // one successful retry per original request; the refresh POST is unauthenticated
    unsubscribe();
  });

  it("deduplicates direct concurrent refresh calls", async () => {
    setTokens(makeTokens());
    let refreshCalls = 0;
    fetchMock.mockImplementation(async () => {
      refreshCalls += 1;
      await new Promise((resolve) => setTimeout(resolve, 5));
      return jsonResponse(makeTokens({ access_token: "fresh", refresh_token: "rotated" }));
    });

    const [first, second] = await Promise.all([refreshAccessToken(), refreshAccessToken()]);
    expect(refreshCalls).toBe(1);
    expect(first?.access_token).toBe("fresh");
    expect(second?.access_token).toBe("fresh");
    expect(getAccessToken()).toBe("fresh");
    expect(getRefreshToken()).toBe("rotated");
  });

  it("clears tokens and emits a cleared event when refresh fails", async () => {
    setTokens(makeTokens());
    const events: AuthEvent[] = [];
    const unsubscribe = subscribeAuthEvents((event) => events.push(event));

    let refreshCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/auth/refresh")) {
        refreshCalls += 1;
        return jsonResponse({ detail: "refresh token reuse detected; all sessions revoked" }, 401);
      }
      return jsonResponse({ detail: "access token expired" }, 401);
    });

    await expect(apiFetch("/auth/me")).rejects.toMatchObject({
      status: 401,
      detail: "access token expired",
    });

    expect(refreshCalls).toBe(1);
    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
    expect(storage.getItem(REFRESH_TOKEN_STORAGE_KEY)).toBeNull();
    expect(events.some((event) => event.type === "cleared" && event.reason === "refresh_failed")).toBe(true);
    unsubscribe();
  });

  it("does not call /auth/refresh when no refresh token is stored", async () => {
    setTokens(makeTokens());
    // Simulate another tab / user clearing persisted storage while memory token is stale.
    storage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
    fetchMock.mockResolvedValueOnce(jsonResponse({ detail: "access token expired" }, 401));

    await expect(apiFetch("/findings")).rejects.toBeInstanceOf(ApiError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/api/v1/findings");
  });

  it("surfaces 429 details with Retry-After", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "too many login attempts; try again later" }, 429, {
        "Retry-After": "30",
      }),
    );

    const error = await apiFetch("/auth/login", {
      method: "POST",
      body: { email: "a@b.c", password: "x" },
      auth: false,
      retryOn401: false,
    }).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(ApiError);
    const apiError = error as ApiError;
    expect(apiError.status).toBe(429);
    expect(apiError.isRateLimited).toBe(true);
    expect(apiError.retryAfter).toBe(30);
    expect(apiError.detail).toBe("too many login attempts; try again later");
    expect(describeApiError(apiError)).toContain("too many login attempts");
    expect(describeApiError(apiError)).toContain("Try again in 30s");
  });

  it("flattens FastAPI validation errors and maps network failures", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        { detail: [{ loc: ["body", "cvss_score"], msg: "Input should be less than or equal to 10" }] },
        422,
      ),
    );
    await expect(apiFetch("/findings", { method: "POST", body: {} })).rejects.toMatchObject({
      status: 422,
      detail: "cvss_score: Input should be less than or equal to 10",
    });

    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    const networkError = await apiFetch("/findings").catch((caught: unknown) => caught);
    expect(networkError).toBeInstanceOf(ApiError);
    expect((networkError as ApiError).status).toBe(0);
    expect((networkError as ApiError).isNetworkError).toBe(true);
  });

  it("ignores stale refresh results when the user logs out mid-refresh", async () => {
    setTokens(makeTokens());
    const deferred: { resolve?: (response: Response) => void } = {};
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          deferred.resolve = resolve;
        }),
    );

    const pending = refreshAccessToken();
    clearAuth("logout");
    deferred.resolve?.(jsonResponse(makeTokens({ access_token: "late", refresh_token: "late-refresh" })));

    expect(await pending).toBeNull();
    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
  });

  it("extracts export filenames from Content-Disposition", () => {
    expect(
      filenameFromContentDisposition('attachment; filename="sentinelops-findings.csv"'),
    ).toBe("sentinelops-findings.csv");
    expect(filenameFromContentDisposition("attachment; filename=alerts.csv")).toBe("alerts.csv");
    expect(
      filenameFromContentDisposition("attachment; filename*=UTF-8''audit%20log.csv"),
    ).toBe("audit log.csv");
    expect(filenameFromContentDisposition(null)).toBeNull();
  });
});
