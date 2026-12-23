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
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";

type ToastTone = "success" | "error" | "info" | "warning";

export interface ToastInput {
  title: string;
  message?: string;
  tone?: ToastTone;
  duration?: number;
}

interface ToastItem extends Required<Omit<ToastInput, "message">> {
  id: string;
  message?: string;
}

interface ToastContextValue {
  toast: (input: ToastInput) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const TONE_STYLES: Record<ToastTone, { container: string; icon: ReactNode }> = {
  success: {
    container: "border-emerald-500/30 bg-slate-900/95 text-emerald-100",
    icon: <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />,
  },
  error: {
    container: "border-rose-500/35 bg-slate-900/95 text-rose-100",
    icon: <XCircle className="h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />,
  },
  warning: {
    container: "border-amber-500/35 bg-slate-900/95 text-amber-100",
    icon: <AlertTriangle className="h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />,
  },
  info: {
    container: "border-indigo-500/35 bg-slate-900/95 text-slate-100",
    icon: <Info className="h-5 w-5 shrink-0 text-indigo-300" aria-hidden="true" />,
  },
};

let toastCounter = 0;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timers = useRef(new Map<string, ReturnType<typeof setTimeout>>());

  const dismiss = useCallback((id: string) => {
    setToasts((current) => current.filter((item) => item.id !== id));
    const timer = timers.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timers.current.delete(id);
    }
  }, []);

  const toast = useCallback(
    (input: ToastInput) => {
      toastCounter += 1;
      const id = `toast-${Date.now()}-${toastCounter}`;
      const tone = input.tone ?? "info";
      const duration = input.duration ?? (tone === "error" ? 8000 : 5000);
      const item: ToastItem = {
        id,
        title: input.title,
        message: input.message,
        tone,
        duration,
      };
      setToasts((current) => [...current.slice(-3), item]);
      if (duration > 0) {
        const timer = setTimeout(() => dismiss(id), duration);
        timers.current.set(id, timer);
      }
    },
    [dismiss],
  );

  useEffect(() => {
    const activeTimers = timers.current;
    return () => {
      for (const timer of activeTimers.values()) clearTimeout(timer);
      activeTimers.clear();
    };
  }, []);

  const value = useMemo(() => ({ toast }), [toast]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="false"
        className="pointer-events-none fixed inset-x-0 bottom-0 z-[80] flex flex-col items-end gap-2 p-4 sm:inset-x-auto sm:right-0 sm:w-[24rem] sm:p-5"
      >
        {toasts.map((item) => {
          const styles = TONE_STYLES[item.tone];
          return (
            <div
              key={item.id}
              role={item.tone === "error" ? "alert" : "status"}
              className={`animate-slide-up pointer-events-auto flex w-full items-start gap-3 rounded-xl border px-4 py-3 shadow-2xl shadow-black/50 backdrop-blur ${styles.container}`}
            >
              {styles.icon}
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold">{item.title}</p>
                {item.message ? (
                  <p className="mt-0.5 break-words text-xs leading-relaxed text-slate-300">
                    {item.message}
                  </p>
                ) : null}
              </div>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                aria-label="Dismiss notification"
                className="rounded-md p-1 text-slate-400 transition-colors hover:bg-white/5 hover:text-slate-100"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const context = useContext(ToastContext);
  if (!context) throw new Error("useToast must be used within a ToastProvider");
  return context;
}
