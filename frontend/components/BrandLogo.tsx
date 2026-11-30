"use client";

import React from "react";
import { cn } from "@/lib/utils";

interface BrandLogoProps {
  compact?: boolean;
  className?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({ compact = false, className }) => {
  return (
    <div className={cn("flex items-center gap-2.5 select-none", className)}>
      <div className="relative h-9 w-9 shrink-0 flex items-center justify-center rounded-xl bg-[#0B1120] border border-[#243247] shadow-sm">
        <svg viewBox="0 0 64 64" fill="none" className="h-6 w-6" aria-hidden="true">
          <defs>
            <linearGradient id="tsLogoGrad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#00D9FF" />
              <stop offset="55%" stopColor="#3B82F6" />
              <stop offset="100%" stopColor="#8B5CF6" />
            </linearGradient>
          </defs>
          <path
            d="M32 7L12 15.5V30C12 43 20.5 53.7 32 57C43.5 53.7 52 43 52 30V15.5L32 7Z"
            fill="#070B14"
            stroke="url(#tsLogoGrad)"
            strokeWidth="3.2"
          />
          <circle cx="32" cy="30.5" r="8.5" stroke="#00D9FF" strokeWidth="2.2" />
          <circle cx="32" cy="30.5" r="3" fill="#00D9FF" />
          <path
            d="M32 17.5V22M32 39V43.5M19 30.5H23.5M40.5 30.5H45"
            stroke="#3B82F6"
            strokeWidth="2.2"
            strokeLinecap="round"
          />
        </svg>
      </div>

      {!compact && (
        <div className="min-w-0">
          <div className="font-display font-bold text-sm tracking-tight text-[var(--text-primary)] flex items-center gap-1.5">
            <span>ThreatScope</span>
            <span className="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[#58A6FF] border border-[var(--border-default)]">
              3.0
            </span>
          </div>
          <div className="text-[10px] text-[var(--text-muted)] truncate">
            AI Security Command Center
          </div>
        </div>
      )}
    </div>
  );
};

