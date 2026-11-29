"use client";

import React from "react";
import { cn } from "@/lib/utils";

interface PageHeaderProps {
  title: string;
  description?: string;
  eyebrow?: string;
  icon?: React.ReactNode;
  actions?: React.ReactNode;
  glass?: boolean;
  className?: string;
}

export const PageHeader: React.FC<PageHeaderProps> = ({
  title,
  description,
  eyebrow,
  icon,
  actions,
  glass = true,
  className,
}) => {
  return (
    <div
      className={cn(
        glass ? "ts-glass rounded-[0.875rem]" : "ts-card",
        "p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4",
        className
      )}
    >
      <div className="min-w-0">
        {eyebrow && (
          <div className="flex flex-wrap items-center gap-2 ts-eyebrow">
            {eyebrow}
          </div>
        )}
        <h1 className="font-display text-xl font-bold text-[var(--text-primary)] mt-1 flex items-center gap-2 tracking-tight">
          {icon}
          <span>{title}</span>
        </h1>
        {description && (
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
  );
};

