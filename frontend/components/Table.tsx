import type { ReactNode, ThHTMLAttributes, TdHTMLAttributes } from "react";
import type { KeyboardEvent, MouseEvent } from "react";

export function Table({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`panel overflow-hidden ${className}`}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-sm">{children}</table>
      </div>
    </div>
  );
}

export function THead({ children }: { children: ReactNode }) {
  return (
    <thead className="sticky top-0 z-10 bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400 backdrop-blur">
      {children}
    </thead>
  );
}

export function TBody({ children }: { children: ReactNode }) {
  return <tbody className="divide-y divide-slate-800/70">{children}</tbody>;
}

export function TR({
  children,
  className = "",
  onClick,
  ariaLabel,
}: {
  children: ReactNode;
  className?: string;
  onClick?: (event: MouseEvent<HTMLTableRowElement>) => void;
  ariaLabel?: string;
}) {
  const interactive = Boolean(onClick);
  const handleKeyDown = interactive
    ? (event: KeyboardEvent<HTMLTableRowElement>) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onClick?.(event as unknown as MouseEvent<HTMLTableRowElement>);
        }
      }
    : undefined;
  return (
    <tr
      className={`${interactive ? "cursor-pointer transition-colors hover:bg-slate-800/40 focus-visible:bg-slate-800/50 focus-visible:outline-none" : ""} ${className}`}
      onClick={onClick}
      onKeyDown={handleKeyDown}
      tabIndex={interactive ? 0 : undefined}
      aria-label={ariaLabel}
    >
      {children}
    </tr>
  );
}

const ALIGN: Record<"left" | "right" | "center", string> = {
  left: "text-left",
  right: "text-right",
  center: "text-center",
};

export function TH({
  children,
  className = "",
  align = "left",
  ...rest
}: ThHTMLAttributes<HTMLTableCellElement> & {
  children?: ReactNode;
  align?: "left" | "right" | "center";
}) {
  return (
    <th
      scope="col"
      className={`whitespace-nowrap px-4 py-3 font-semibold ${ALIGN[align]} ${className}`}
      {...rest}
    >
      {children}
    </th>
  );
}

export function TD({
  children,
  className = "",
  align = "left",
  ...rest
}: TdHTMLAttributes<HTMLTableCellElement> & {
  children?: ReactNode;
  align?: "left" | "right" | "center";
}) {
  return (
    <td className={`px-4 py-3 align-middle ${ALIGN[align]} ${className}`} {...rest}>
      {children}
    </td>
  );
}
