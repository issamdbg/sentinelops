/**
 * Typed SentinelOps API client.
 *
 * Auth design
 * -----------
 * - The short-lived **access token lives only in module memory** and is attached as
 *   `Authorization: Bearer <token>` on each request. It is never written to storage.
 * - The **refresh token is persisted in localStorage** (`so_refresh_token`) so a page
 *   reload can restore the session by calling `POST /auth/refresh`. The backend rotates
 *   refresh tokens on every use and revokes the whole family on reuse, which limits the
 *   blast radius if a stored token leaks. The trade-off (XSS readability) is mitigated
 *   by a strict CSP, React auto-escaping and never rendering raw HTML.
 * - A non-secret `so_session=1` cookie mirrors "has a refresh token" so Next middleware
 *   can perform fast route redirects. It carries no authority: every API call is still
 *   authenticated and authorized server-side by JWT.
 * - On a 401, a SINGLE refresh request is shared by all concurrent requests via
 *   `refreshPromise`. Requests whose 401 arrives after the refresh already finished
 *   detect that the in-memory access token changed and simply retry with the new token
 *   instead of starting another refresh. The original request is retried once.
 * - If the refresh fails, tokens are cleared and an auth event is emitted so the
 *   AuthProvider can redirect to `/login`.
 */

import type { TokenResponse } from "./types";

export const API_PREFIX = "/api/v1";
export const REFRESH_TOKEN_STORAGE_KEY = "so_refresh_token";
export const SESSION_COOKIE_NAME = "so_session";

export type QueryValue = string | number | boolean | null | undefined;
export type QueryParams = Record<string, QueryValue>;
export type HttpMethod = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

export function getApiBaseUrl(): string {
  return (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/+$/, "");
}

export function getApiRoot(): string {
  return `${getApiBaseUrl()}${API_PREFIX}`;
}

/** Build the WebSocket URL for an API path (e.g. `/ws/alerts?token=...`). */
export function getWsUrl(path: string, query?: QueryParams): string {
  const httpUrl = buildUrl(path, query);
  return httpUrl.replace(/^http/i, "ws");
}

export function buildUrl(path: string, query?: QueryParams): string {
  const base = /^https?:\/\//i.test(path)
    ? path
    : `${getApiRoot()}${path.startsWith("/") ? path : `/${path}`}`;
  if (!query) return base;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    params.set(key, String(value));
  }
  const queryString = params.toString();
  if (!queryString) return base;
  return `${base}${base.includes("?") ? "&" : "?"}${queryString}`;
}

/* ------------------------------------------------------------------ ApiError */

export interface ApiErrorOptions {
  retryAfter?: number | string;
  payload?: unknown;
}

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly retryAfter?: number | string;
  readonly payload?: unknown;

  constructor(status: number, detail: string, options: ApiErrorOptions = {}) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.retryAfter = options.retryAfter;
    this.payload = options.payload;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isRateLimited(): boolean {
    return this.status === 429;
  }

  get isNetworkError(): boolean {
    return this.status === 0;
  }
}

interface ValidationIssue {
  loc?: Array<string | number>;
  msg?: string;
}

function formatValidationIssues(issues: ValidationIssue[]): string {
  return issues
    .map((issue) => {
      const location = Array.isArray(issue.loc) ? issue.loc.slice(1).join(".") : "";
      const message = issue.msg || "invalid value";
      return location ? `${location}: ${message}` : message;
    })
    .join("; ");
}

function parseRetryAfter(header: string | null): number | string | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  return Number.isFinite(seconds) ? seconds : header;
}

function extractErrorDetail(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    if (typeof record.detail === "string" && record.detail.trim()) return record.detail;
    if (Array.isArray(record.detail)) {
      const formatted = formatValidationIssues(record.detail as ValidationIssue[]);
      if (formatted) return formatted;
    }
    if (typeof record.message === "string" && record.message.trim()) return record.message;
  }
  if (typeof payload === "string" && payload.trim() && payload.length < 300) return payload;
  return fallback;
}

async function errorFromResponse(response: Response): Promise<ApiError> {
  let payload: unknown;
  const fallback = response.statusText || `Request failed with status ${response.status}`;
  try {
    const text = await response.text();
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }
  } catch {
    // Ignore body read failures; the status code is still meaningful.
  }
  const detail = extractErrorDetail(payload, fallback);
  return new ApiError(response.status, detail, {
    retryAfter: parseRetryAfter(response.headers.get("retry-after")),
    payload,
  });
}

/** Turn any thrown value into a safe, human readable message for banners/toasts. */
export function describeApiError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 429) {
      const retry =
        typeof error.retryAfter === "number"
          ? ` Try again in ${error.retryAfter}s.`
          : typeof error.retryAfter === "string"
            ? ` Try again after ${error.retryAfter}.`
            : "";
      return `${error.detail}.${retry}`;
    }
    if (error.status === 0) return error.detail;
    if (error.status === 401) return error.detail || "Your session is invalid or has expired.";
    if (error.status === 403)
      return error.detail || "You do not have permission to perform this action.";
    return error.detail || "Request failed.";
  }
  if (error instanceof Error) return error.message || "Unexpected error.";
  return "Unexpected error.";
}

/* ------------------------------------------------------------ token storage */

let accessToken: string | null = null;
let authEpoch = 0;
const memoryFallback = new Map<string, string>();

function getStorage(): Storage | null {
  try {
    if (typeof globalThis !== "undefined" && "localStorage" in globalThis) {
      const storage = (globalThis as { localStorage?: Storage }).localStorage;
      if (storage) return storage;
    }
  } catch {
    // Access to localStorage can throw (privacy mode, sandboxed iframes).
  }
  return null;
}

function storageGet(key: string): string | null {
  const storage = getStorage();
  if (storage) {
    try {
      return storage.getItem(key);
    } catch {
      // fall through to memory
    }
  }
  return memoryFallback.get(key) ?? null;
}

function storageSet(key: string, value: string): void {
  const storage = getStorage();
  if (storage) {
    try {
      storage.setItem(key, value);
      return;
    } catch {
      // fall through to memory
    }
  }
  memoryFallback.set(key, value);
}

function storageRemove(key: string): void {
  const storage = getStorage();
  if (storage) {
    try {
      storage.removeItem(key);
    } catch {
      // ignore
    }
  }
  memoryFallback.delete(key);
}

function setSessionCookie(): void {
  if (typeof document === "undefined") return;
  const secure = typeof location !== "undefined" && location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${SESSION_COOKIE_NAME}=1; Path=/; SameSite=Lax; Max-Age=604800${secure}`;
}

function clearSessionCookie(): void {
  if (typeof document === "undefined") return;
  document.cookie = `${SESSION_COOKIE_NAME}=; Path=/; SameSite=Lax; Max-Age=0`;
}

/* ------------------------------------------------------------------- events */

export type AuthEvent =
  | { type: "tokens"; tokens: TokenResponse }
  | { type: "cleared"; reason: "refresh_failed" | "logout" };

type AuthListener = (event: AuthEvent) => void;
const authListeners = new Set<AuthListener>();

export function subscribeAuthEvents(listener: AuthListener): () => void {
  authListeners.add(listener);
  return () => {
    authListeners.delete(listener);
  };
}

function emitAuthEvent(event: AuthEvent): void {
  for (const listener of Array.from(authListeners)) {
    try {
      listener(event);
    } catch {
      // A faulty listener must never break authentication flow.
    }
  }
}

/* ------------------------------------------------------------ token actions */

export function getAccessToken(): string | null {
  return accessToken;
}

export function getRefreshToken(): string | null {
  return storageGet(REFRESH_TOKEN_STORAGE_KEY);
}

/** Set just the in-memory access token (mainly for tests/hydration). */
export function setAccessToken(token: string | null): void {
  accessToken = token;
}

/** Persist a freshly issued session (login, MFA verify). Invalidates in-flight refreshes. */
export function setTokens(tokens: TokenResponse): void {
  authEpoch += 1;
  accessToken = tokens.access_token;
  storageSet(REFRESH_TOKEN_STORAGE_KEY, tokens.refresh_token);
  setSessionCookie();
  emitAuthEvent({ type: "tokens", tokens });
}

/** Clear access token, persisted refresh token and the session marker cookie. */
export function clearAuth(reason: "refresh_failed" | "logout" = "logout"): void {
  authEpoch += 1;
  accessToken = null;
  storageRemove(REFRESH_TOKEN_STORAGE_KEY);
  clearSessionCookie();
  emitAuthEvent({ type: "cleared", reason });
}

/* ------------------------------------------------------------ refresh queue */

let refreshPromise: Promise<TokenResponse | null> | null = null;

async function performRefresh(): Promise<TokenResponse | null> {
  const refreshToken = getRefreshToken();
  if (!refreshToken) return null;
  const epoch = authEpoch;
  try {
    const response = await fetch(buildUrl("/auth/refresh"), {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
      cache: "no-store",
    });
    if (!response.ok) {
      if (epoch === authEpoch) clearAuth("refresh_failed");
      return null;
    }
    const payload = (await response.json()) as Partial<TokenResponse>;
    if (
      !payload ||
      typeof payload.access_token !== "string" ||
      typeof payload.refresh_token !== "string"
    ) {
      if (epoch === authEpoch) clearAuth("refresh_failed");
      return null;
    }
    if (epoch !== authEpoch) return null; // logout/login happened while refreshing
    const tokens = payload as TokenResponse;
    accessToken = tokens.access_token;
    storageSet(REFRESH_TOKEN_STORAGE_KEY, tokens.refresh_token);
    setSessionCookie();
    emitAuthEvent({ type: "tokens", tokens });
    return tokens;
  } catch {
    if (epoch === authEpoch) clearAuth("refresh_failed");
    return null;
  }
}

/**
 * Exchange the stored refresh token for a new token pair. Concurrent callers share the
 * same in-flight promise, so at most one `/auth/refresh` request is in flight.
 * Returns `null` (and clears auth) when there is no refresh token or the refresh fails.
 */
export function refreshAccessToken(): Promise<TokenResponse | null> {
  if (refreshPromise) return refreshPromise;
  if (!getRefreshToken()) return Promise.resolve(null);
  const pending = performRefresh().finally(() => {
    if (refreshPromise === pending) refreshPromise = null;
  });
  refreshPromise = pending;
  return pending;
}

/* ------------------------------------------------------------- request core */

export interface ApiRequestOptions {
  method?: HttpMethod;
  body?: unknown;
  query?: QueryParams;
  auth?: boolean;
  retryOn401?: boolean;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

function isAbortError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "name" in error &&
    (error as { name?: string }).name === "AbortError"
  );
}

function isFormLike(body: unknown): body is BodyInit {
  return (
    (typeof FormData !== "undefined" && body instanceof FormData) ||
    (typeof Blob !== "undefined" && body instanceof Blob) ||
    (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) ||
    typeof body === "string"
  );
}

function serializeBody(body: unknown): { body?: BodyInit; contentType?: string } {
  if (body === undefined || body === null) return {};
  if (isFormLike(body)) {
    return {
      body,
      contentType: typeof body === "string" ? "application/json" : undefined,
    };
  }
  return { body: JSON.stringify(body), contentType: "application/json" };
}

async function sendRequest(
  url: string,
  init: RequestInit,
  token: string | null,
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  try {
    return await fetch(url, { ...init, headers, cache: "no-store" });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(
      0,
      "Unable to reach the SentinelOps API. Check that the backend is running and NEXT_PUBLIC_API_URL is correct.",
    );
  }
}

/**
 * Execute an authenticated fetch with transparent single-retry refresh on 401.
 * Exposed for downloads and the WebSocket/token helpers; most callers use `apiFetch`.
 */
export async function authorizedFetch(
  url: string,
  init: RequestInit = {},
  options: { auth?: boolean; retryOn401?: boolean } = {},
): Promise<Response> {
  const auth = options.auth !== false;
  const retryOn401 = options.retryOn401 !== false;

  if (auth && !accessToken) {
    await refreshAccessToken();
  }
  let tokenUsed = auth ? accessToken : null;
  let response = await sendRequest(url, init, tokenUsed);

  if (response.status === 401 && auth && retryOn401) {
    // If another request already rotated the access token, just retry with it.
    let nextToken = accessToken && accessToken !== tokenUsed ? accessToken : null;
    if (!nextToken) {
      const refreshed = await refreshAccessToken();
      nextToken = refreshed?.access_token ?? accessToken;
    }
    if (nextToken && nextToken !== tokenUsed) {
      tokenUsed = nextToken;
      response = await sendRequest(url, init, tokenUsed);
    }
  }
  return response;
}

async function parseResponseBody<T>(response: Response): Promise<T> {
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  if (!text) return undefined as T;
  const contentType = response.headers.get("content-type") || "";
  const looksLikeJson =
    contentType.includes("json") || /^\s*[[{]/.test(text);
  if (looksLikeJson) {
    try {
      return JSON.parse(text) as T;
    } catch {
      return text as unknown as T;
    }
  }
  return text as unknown as T;
}

/** Typed JSON request against the SentinelOps API. Throws `ApiError` on failure. */
export async function apiFetch<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const { method = "GET", body, query, auth = true, retryOn401 = true, signal, headers } = options;
  const url = buildUrl(path, query);
  const serialized = serializeBody(body);
  const requestHeaders = new Headers(headers);
  if (serialized.contentType) requestHeaders.set("Content-Type", serialized.contentType);

  const init: RequestInit = {
    method,
    headers: requestHeaders,
    body: serialized.body,
    signal,
  };

  const response = await authorizedFetch(url, init, { auth, retryOn401 });
  if (!response.ok) throw await errorFromResponse(response);
  return parseResponseBody<T>(response);
}

/* ----------------------------------------------------------------- downloads */

/** Extract a filename from a Content-Disposition header (RFC 6266 quoted or unquoted). */
export function filenameFromContentDisposition(header: string | null): string | null {
  if (!header) return null;
  const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim().replace(/^"|"$/g, ""));
    } catch {
      // fall through
    }
  }
  const quotedMatch = /filename="([^"]+)"/i.exec(header);
  if (quotedMatch?.[1]) return quotedMatch[1].trim();
  const plainMatch = /filename=([^;]+)/i.exec(header);
  if (plainMatch?.[1]) return plainMatch[1].trim().replace(/^"|"$/g, "");
  return null;
}

export interface DownloadRequestOptions {
  query?: QueryParams;
  filename?: string;
  signal?: AbortSignal;
}

export interface DownloadedFile {
  blob: Blob;
  filename: string;
}

/** Authenticated binary/text download (CSV exports) with refresh handling. */
export async function fetchDownload(
  path: string,
  options: DownloadRequestOptions = {},
): Promise<DownloadedFile> {
  const url = buildUrl(path, options.query);
  const response = await authorizedFetch(url, {
    method: "GET",
    headers: { Accept: "text/csv, application/json" },
    signal: options.signal,
  });
  if (!response.ok) throw await errorFromResponse(response);
  const blob = await response.blob();
  const filename =
    filenameFromContentDisposition(response.headers.get("content-disposition")) ||
    options.filename ||
    "sentinelops-export.csv";
  return { blob, filename };
}

/** Trigger a browser download for an authenticated export endpoint. */
export async function downloadFile(
  path: string,
  options: DownloadRequestOptions = {},
): Promise<void> {
  const { blob, filename } = await fetchDownload(path, options);
  if (typeof document === "undefined" || typeof URL === "undefined") return;
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = "noopener";
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}
