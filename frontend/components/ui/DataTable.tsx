"use client";

import React from "react";
import { cn } from "@/lib/utils";
import { EmptyState, SkeletonBlock } from "@/components/ui/Card";

export type TableDensity = "compact" | "comfortable";

interface DataTableShellProps {
  children: React.ReactNode;
  loading?: boolean;
  empty?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: React.ReactNode;
  skeletonRows?: number;
  className?: string;
}

export const DataTableShell: React.FC<DataTableShellProps> = ({
  children,
  loading = false,
  empty = false,
  emptyTitle = "No records found",
  emptyDescription,
  emptyAction,
  skeletonRows = 5,
  className,
}) => {
  if (loading) {
    return (
      <div className={cn("ts-table-shell p-4 space-y-2.5", className)}>
        {Array.from({ length: skeletonRows }).map((_, i) => (
          <SkeletonBlock key={i} className="h-10 w-full rounded-lg" />
        ))}
      </div>
    );
  }

  if (empty) {
    return (
      <div className={cn("ts-table-shell", className)}>
        <EmptyState
          title={emptyTitle}
          description={emptyDescription}
          action={emptyAction}
        />
      </div>
    );
  }

  return (
    <div className={cn("ts-table-shell", className)}>
      <table className="w-full text-left border-collapse ts-tabular">{children}</table>
    </div>
  );
};

export const DataTableHead: React.FC<
  React.HTMLAttributes<HTMLTableSectionElement> & { sticky?: boolean }
> = ({ sticky = false, className, children, ...rest }) => (
  <thead
    className={cn(
      "bg-[var(--bg-elevated)]/85 border-b border-[var(--border-default)] text-[10px] font-mono uppercase tracking-wider text-[var(--text-muted)]",
      sticky && "sticky top-0 z-10 backdrop-blur-md",
      className
    )}
    {...rest}
  >
    {children}
  </thead>
);

export const DataTableRow: React.FC<
  React.HTMLAttributes<HTMLTableRowElement> & { interactive?: boolean }
> = ({ interactive = true, className, children, ...rest }) => (
  <tr
    className={cn(
      "ts-table-row text-xs text-[var(--text-primary)]",
      interactive && "cursor-pointer",
      className
    )}
    {...rest}
  >
    {children}
  </tr>
);

export const DataTableCell: React.FC<
  React.TdHTMLAttributes<HTMLTableCellElement> & { density?: TableDensity }
> = ({ density = "comfortable", className, children, ...rest }) => (
  <td
    className={cn(
      density === "compact" ? "px-3 py-2" : "px-4 py-3",
      "align-middle",
      className
    )}
    {...rest}
  >
    {children}
  </td>
);

