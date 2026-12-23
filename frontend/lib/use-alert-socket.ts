"use client";

import { useEffect, useRef, useState } from "react";

import { getWsUrl } from "./api-client";
import type { AlertRead, AlertWsServerMessage } from "./types";

export type LiveStatus = "connecting" | "live" | "reconnecting" | "offline";

export interface UseAlertSocketOptions {
  token: string | null;
  onAlert: (alert: AlertRead) => void;
  enabled?: boolean;
}

export interface UseAlertSocketResult {
  status: LiveStatus;
  lastEventAt: number | null;
}

const MAX_BACKOFF_MS = 30_000;
const BASE_BACKOFF_MS = 1_000;
const PING_INTERVAL_MS = 25_000;

/**
 * Live alert feed over `/api/v1/ws/alerts?token=<access>`.
 *
 * - Exponential backoff with jitter: 1s, 2s, 4s, 8s, 16s, 30s (+ up to 25% jitter).
 * - Reconnects cleanly when the access token rotates or the component unmounts:
 *   timers are cleared and handlers are detached before closing the socket.
 * - Sends periodic `"ping"` frames so idle connections stay alive through proxies.
 */
export function useAlertSocket({
  token,
  onAlert,
  enabled = true,
}: UseAlertSocketOptions): UseAlertSocketResult {
  const [status, setStatus] = useState<LiveStatus>("connecting");
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const onAlertRef = useRef(onAlert);

  useEffect(() => {
    onAlertRef.current = onAlert;
  }, [onAlert]);

  useEffect(() => {
    if (!enabled || !token) return;

    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;

    const clearTimers = () => {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (pingTimer) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      attempt += 1;
      setStatus("reconnecting");
      const exponential = Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** Math.min(attempt - 1, 5));
      const jitter = Math.floor(Math.random() * exponential * 0.25);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        connect();
      }, exponential + jitter);
    };

    const connect = () => {
      if (disposed) return;
      setStatus(attempt === 0 ? "connecting" : "reconnecting");
      const url = getWsUrl("/ws/alerts", { token });
      let ws: WebSocket;
      try {
        ws = new WebSocket(url);
      } catch {
        scheduleReconnect();
        return;
      }
      socket = ws;

      ws.onopen = () => {
        if (disposed || socket !== ws) return;
        attempt = 0;
        setStatus("live");
        setLastEventAt(Date.now());
        pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // The close handler will schedule a reconnect.
            }
          }
        }, PING_INTERVAL_MS);
      };

      ws.onmessage = (event: MessageEvent) => {
        if (disposed || socket !== ws) return;
        try {
          const message = JSON.parse(String(event.data)) as AlertWsServerMessage;
          if (message.type === "alert" && message.alert) {
            setLastEventAt(Date.now());
            onAlertRef.current(message.alert);
          }
        } catch {
          // Ignore malformed frames (e.g. proxy keep-alives).
        }
      };

      ws.onerror = () => {
        // Browsers always follow an error with close; reconnect is handled there.
      };

      ws.onclose = () => {
        if (disposed || socket !== ws) return;
        socket = null;
        if (pingTimer) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        scheduleReconnect();
      };
    };

    connect();

    return () => {
      disposed = true;
      clearTimers();
      if (socket) {
        const current = socket;
        socket = null;
        current.onopen = null;
        current.onmessage = null;
        current.onerror = null;
        current.onclose = null;
        try {
          current.close(1000, "client navigating away");
        } catch {
          // Socket may already be closed.
        }
      }
    };
  }, [token, enabled]);

  const active = enabled && Boolean(token);
  return { status: active ? status : "offline", lastEventAt };
}
