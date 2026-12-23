"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { usePathname, useRouter } from "next/navigation";

import {
  apiFetch,
  clearAuth,
  getAccessToken,
  getRefreshToken,
  refreshAccessToken,
  setAccessToken as setMemoryAccessToken,
  setTokens,
  subscribeAuthEvents,
} from "./api-client";
import {
  isMfaRequired,
  type LoginResponse,
  type LogoutResponse,
  type TokenResponse,
  type User,
} from "./types";

export type LoginResult =
  | { mfaRequired: true; mfaToken: string }
  | { mfaRequired: false };

export interface AuthContextValue {
  user: User | null;
  accessToken: string | null;
  loading: boolean;
  isAuthenticated: boolean;
  /** One-shot notice explaining why the previous session ended (shown on /login). */
  notice: string | null;
  clearNotice: () => void;
  login: (email: string, password: string) => Promise<LoginResult>;
  verifyMfa: (mfaToken: string, code: string) => Promise<void>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
  refreshUser: () => Promise<User>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const pathnameRef = useRef(pathname);
  const [user, setUser] = useState<User | null>(null);
  const [accessToken, setAccessTokenState] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    pathnameRef.current = pathname;
  }, [pathname]);

  // Keep React state in sync with tokens issued/cleared anywhere in the app
  // (login, MFA verification, background refresh, failed refresh, logout).
  useEffect(() => {
    const unsubscribe = subscribeAuthEvents((event) => {
      if (event.type === "tokens") {
        setMemoryAccessToken(event.tokens.access_token);
        setAccessTokenState(event.tokens.access_token);
        setUser(event.tokens.user);
        setLoading(false);
        return;
      }
      setMemoryAccessToken(null);
      setAccessTokenState(null);
      setUser(null);
      setLoading(false);
      if (event.reason === "logout") return; // explicit logout navigates itself
      setNotice("Your session expired or was revoked. Please sign in again.");
      if (pathnameRef.current !== "/login") {
        router.replace("/login");
      }
    });
    return unsubscribe;
  }, [router]);

  // Boot: restore the session from the persisted refresh token exactly once.
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const tokens = await refreshAccessToken();
        if (!cancelled && tokens) {
          setMemoryAccessToken(tokens.access_token);
          setAccessTokenState(tokens.access_token);
          setUser(tokens.user);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const applyTokenResponse = useCallback((tokens: TokenResponse) => {
    setTokens(tokens);
    setMemoryAccessToken(tokens.access_token);
    setAccessTokenState(tokens.access_token);
    setUser(tokens.user);
    setNotice(null);
    setLoading(false);
  }, []);

  const clearNotice = useCallback(() => setNotice(null), []);

  const login = useCallback(async (email: string, password: string): Promise<LoginResult> => {
    const response = await apiFetch<LoginResponse>("/auth/login", {
      method: "POST",
      body: { email: email.trim().toLowerCase(), password },
      auth: false,
      retryOn401: false,
    });
    if (isMfaRequired(response)) {
      return { mfaRequired: true, mfaToken: response.mfa_token };
    }
    applyTokenResponse(response);
    return { mfaRequired: false };
  }, [applyTokenResponse]);

  const verifyMfa = useCallback(
    async (mfaToken: string, code: string): Promise<void> => {
      const tokens = await apiFetch<TokenResponse>("/auth/mfa/verify", {
        method: "POST",
        body: { mfa_token: mfaToken, code: code.trim().replace(/\s+/g, " ") },
        auth: false,
        retryOn401: false,
      });
      applyTokenResponse(tokens);
    },
    [applyTokenResponse],
  );

  const logout = useCallback(async (): Promise<void> => {
    const refreshToken = getRefreshToken();
    try {
      await apiFetch<LogoutResponse>("/auth/logout", {
        method: "POST",
        body: { refresh_token: refreshToken },
      });
    } catch {
      // Local sign-out must always succeed, even if the API is unreachable.
    } finally {
      clearAuth("logout");
      setUser(null);
      setAccessTokenState(null);
      setNotice(null);
      router.replace("/login");
    }
  }, [router]);

  const logoutAll = useCallback(async (): Promise<void> => {
    await apiFetch<LogoutResponse>("/auth/logout-all", { method: "POST" });
    clearAuth("logout");
    setUser(null);
    setAccessTokenState(null);
    setNotice(null);
    router.replace("/login");
  }, [router]);

  const refreshUser = useCallback(async (): Promise<User> => {
    const me = await apiFetch<User>("/auth/me");
    setUser(me);
    return me;
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      accessToken,
      loading,
      isAuthenticated: Boolean(user && accessToken),
      notice,
      clearNotice,
      login,
      verifyMfa,
      logout,
      logoutAll,
      refreshUser,
    }),
    [
      user,
      accessToken,
      loading,
      notice,
      clearNotice,
      login,
      verifyMfa,
      logout,
      logoutAll,
      refreshUser,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}

export { getAccessToken };
