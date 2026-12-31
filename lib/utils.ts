import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { CvssSeverity, PriorityLevel } from '@/lib/types/vulnerability';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(dateStr?: string | null): string {
  if (!dateStr) return 'Unavailable';
  const parsed = new Date(dateStr);
  if (Number.isNaN(parsed.getTime())) return dateStr;
  return parsed.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function formatPercent(value?: number | null, decimals = 3): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return 'Unavailable';
  }
  return `${value.toFixed(decimals)}%`;
}

export function isCveId(input: string): boolean {
  return /^CVE-\d{4}-\d{4,}$/i.test(input.trim());
}

export function normalizeCveId(input: string): string {
  return input.trim().toUpperCase();
}

export function isCweId(input: string): boolean {
  return /^CWE-\d+$/i.test(input.trim());
}

export function normalizeCweId(input: string): string {
  const trimmed = input.trim().toUpperCase();
  if (trimmed.startsWith('CWE-')) return trimmed;
  if (/^\d+$/.test(trimmed)) return `CWE-${trimmed}`;
  return trimmed;
}

export function severityBadgeClass(severity?: CvssSeverity | string | null): string {
  switch ((severity ?? 'UNKNOWN').toUpperCase()) {
    case 'CRITICAL':
      return 'bg-rose-600/15 text-rose-600 dark:text-rose-400 border-rose-500/40';
    case 'HIGH':
      return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/40';
    case 'MEDIUM':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40';
    case 'LOW':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/40';
    case 'NONE':
      return 'bg-zinc-500/15 text-zinc-700 dark:text-zinc-300 border-zinc-500/40';
    default:
      return 'bg-[var(--bg-elevated)] text-[var(--text-muted)] border-[var(--border-strong)]';
  }
}

export function priorityBadgeClass(priority: PriorityLevel): string {
  switch (priority) {
    case 'Critical':
      return 'bg-rose-600 text-white border-rose-600 dark:bg-rose-500/20 dark:text-rose-300 dark:border-rose-500/50';
    case 'High':
      return 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40';
    case 'Medium':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40';
    case 'Low':
      return 'bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-strong)]';
  }
}

export function priorityActionLabel(priority: PriorityLevel): string {
  switch (priority) {
    case 'Critical':
      return 'Fix Immediately';
    case 'High':
      return 'Fix Soon';
    case 'Medium':
      return 'Schedule Fix';
    case 'Low':
      return 'Monitor';
  }
}

export function parseQueryInput(raw: string): {
  mode: 'cve' | 'product' | 'product-version';
  cveId?: string;
  productQuery: string;
  version?: string;
} {
  const cleaned = raw.trim().replace(/\s+/g, ' ');
  if (isCveId(cleaned)) {
    return {
      mode: 'cve',
      cveId: normalizeCveId(cleaned),
      productQuery: cleaned,
    };
  }

  // Extract trailing version pattern like "2.4.49", "9.0.80", "1.24.0", "1.1.1k", "v2.4.49"
  const versionMatch = cleaned.match(/^(.*?)\s+v?(\d+(?:\.\d+)+(?:[a-zA-Z0-9._-]*)?)$/);
  if (versionMatch && versionMatch[1].trim().length > 0) {
    return {
      mode: 'product-version',
      productQuery: versionMatch[1].trim(),
      version: versionMatch[2].trim(),
    };
  }

  return {
    mode: 'product',
    productQuery: cleaned,
  };
}

export function escapeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
