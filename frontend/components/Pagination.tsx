"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";

export function paginationRange(page: number, pages: number): Array<number | "ellipsis"> {
  if (pages <= 7) return Array.from({ length: pages }, (_, index) => index + 1);
  const range: Array<number | "ellipsis"> = [1];
  const start = Math.max(2, page - 1);
  const end = Math.min(pages - 1, page + 1);
  if (start > 2) range.push("ellipsis");
  for (let current = start; current <= end; current += 1) range.push(current);
  if (end < pages - 1) range.push("ellipsis");
  range.push(pages);
  return range;
}

export interface PaginationProps {
  page: number;
  pages: number;
  total: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  disabled?: boolean;
  itemLabel?: string;
}

export function Pagination({
  page,
  pages,
  total,
  pageSize,
  onPageChange,
  disabled = false,
  itemLabel = "results",
}: PaginationProps) {
  if (total <= 0) return null;
  const safePages = Math.max(1, pages);
  const current = Math.min(Math.max(1, page), safePages);
  const from = (current - 1) * pageSize + 1;
  const to = Math.min(total, current * pageSize);
  const range = paginationRange(current, safePages);

  const go = (target: number) => {
    if (disabled) return;
    const clamped = Math.min(Math.max(1, target), safePages);
    if (clamped !== current) onPageChange(clamped);
  };

  const navButton =
    "inline-flex h-8 min-w-8 items-center justify-center rounded-lg border border-slate-700/80 bg-slate-950/50 px-2 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800/70 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 disabled:cursor-not-allowed disabled:opacity-40";

  return (
    <nav
      aria-label="Pagination"
      className="flex flex-col gap-3 px-1 sm:flex-row sm:items-center sm:justify-between"
    >
      <p className="text-xs text-slate-400">
        Showing <span className="font-medium text-slate-200">{from}</span>–
        <span className="font-medium text-slate-200">{to}</span> of{" "}
        <span className="font-medium text-slate-200">{total}</span> {itemLabel}
      </p>
      <div className="flex items-center gap-1">
        <button
          type="button"
          className={navButton}
          onClick={() => go(current - 1)}
          disabled={disabled || current <= 1}
          aria-label="Previous page"
        >
          <ChevronLeft className="h-4 w-4" aria-hidden="true" />
        </button>
        {range.map((entry, index) =>
          entry === "ellipsis" ? (
            <span key={`gap-${index}`} className="px-1.5 text-xs text-slate-500" aria-hidden="true">
              …
            </span>
          ) : (
            <button
              key={entry}
              type="button"
              className={`${navButton} ${
                entry === current
                  ? "border-indigo-500/50 bg-indigo-500/15 text-indigo-200"
                  : ""
              }`}
              onClick={() => go(entry)}
              disabled={disabled}
              aria-label={`Page ${entry}`}
              aria-current={entry === current ? "page" : undefined}
            >
              {entry}
            </button>
          ),
        )}
        <button
          type="button"
          className={navButton}
          onClick={() => go(current + 1)}
          disabled={disabled || current >= safePages}
          aria-label="Next page"
        >
          <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
    </nav>
  );
}
