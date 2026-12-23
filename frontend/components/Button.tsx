import type { ButtonHTMLAttributes, ReactNode } from "react";
import { Loader2 } from "lucide-react";

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "outline"
  | "ghost"
  | "danger"
  | "dangerOutline";
export type ButtonSize = "sm" | "md" | "lg" | "icon" | "iconSm";

const BASE_CLASSES =
  "inline-flex items-center justify-center whitespace-nowrap rounded-lg font-medium transition-colors " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 focus-visible:ring-offset-2 " +
  "focus-visible:ring-offset-slate-950 disabled:cursor-not-allowed disabled:opacity-50";

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    "border border-indigo-400/30 bg-indigo-500 text-white shadow-sm shadow-indigo-950/60 hover:bg-indigo-400 active:bg-indigo-500",
  secondary:
    "border border-slate-700 bg-slate-800/80 text-slate-100 hover:border-slate-600 hover:bg-slate-700/80",
  outline:
    "border border-slate-700 bg-slate-950/40 text-slate-200 hover:border-slate-600 hover:bg-slate-800/70",
  ghost: "border border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-100",
  danger:
    "border border-rose-400/30 bg-rose-600 text-white shadow-sm shadow-rose-950/50 hover:bg-rose-500",
  dangerOutline:
    "border border-rose-800/70 bg-transparent text-rose-300 hover:border-rose-700 hover:bg-rose-950/40 hover:text-rose-200",
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: "h-8 gap-1.5 px-3 text-xs",
  md: "h-9 gap-2 px-3.5 text-sm",
  lg: "h-10 gap-2 px-4 text-sm",
  icon: "h-9 w-9 p-0",
  iconSm: "h-8 w-8 p-0",
};

export function buttonClasses({
  variant = "primary",
  size = "md",
  className = "",
}: {
  variant?: ButtonVariant;
  size?: ButtonSize;
  className?: string;
} = {}): string {
  return `${BASE_CLASSES} ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`.trim();
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  children?: ReactNode;
}

export function Button({
  variant = "primary",
  size = "md",
  loading = false,
  className = "",
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={buttonClasses({ variant, size, className })}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
      {children}
    </button>
  );
}
