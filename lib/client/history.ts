'use client';

import type { ScanHistoryItem, SearchQueryResult } from '@/lib/types/vulnerability';

const STORAGE_KEY = 'vulnintel_scan_history_v1';
const LAST_RESULT_KEY = 'vulnintel_last_search_result_v1';
const MAX_HISTORY = 30;

export function loadScanHistory(): ScanHistoryItem[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveScanToHistory(result: SearchQueryResult): void {
  if (typeof window === 'undefined') return;
  try {
    const entry: ScanHistoryItem = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      query: result.query,
      mode: result.mode,
      vendor: result.resolvedProduct?.vendor,
      product: result.resolvedProduct?.product,
      version: result.resolvedProduct?.version,
      totalCves: result.metrics.totalCves,
      critical: result.metrics.critical,
      high: result.metrics.high,
      highEpss: result.metrics.highEpss,
      kevListed: result.metrics.kevListed,
      exposureContext: result.exposureContext,
      timestamp: result.timestamp,
      topCveIds: result.items.slice(0, 5).map((i) => i.id),
    };

    const existing = loadScanHistory().filter(
      (item) => !(item.query.toLowerCase() === entry.query.toLowerCase() && item.mode === entry.mode)
    );
    const updated = [entry, ...existing].slice(0, MAX_HISTORY);
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    window.localStorage.setItem(LAST_RESULT_KEY, JSON.stringify(result));
  } catch {
    // Ignore storage quota errors
  }
}

export function loadLastSearchResult(): SearchQueryResult | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(LAST_RESULT_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as SearchQueryResult;
  } catch {
    return null;
  }
}

export function clearScanHistory(): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // noop
  }
}
