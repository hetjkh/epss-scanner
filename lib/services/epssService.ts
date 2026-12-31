import type { EpssData, EpssHistoryData, EpssHistoryPoint } from '@/lib/types/vulnerability';
import { getCache, getTodayUtcDate, setCache, TTL } from '@/lib/services/cache';
import { fetchJsonWithRetry } from '@/lib/services/httpClient';

export const FIRST_EPSS_BASE_URL = 'https://api.first.org/data/v1/epss';

interface FirstEpssTimeSeriesEntry {
  date: string;
  epss: string;
  percentile: string;
}

interface FirstEpssItem {
  cve: string;
  epss: string;
  percentile: string;
  date: string;
  'time-series'?: FirstEpssTimeSeriesEntry[];
  time_series?: FirstEpssTimeSeriesEntry[];
}

interface FirstEpssResponse {
  status: string;
  'status-code': number;
  version: string;
  total: number;
  data: FirstEpssItem[];
}

function toEpssData(item: FirstEpssItem, cachedAt: string): EpssData | null {
  const score = Number.parseFloat(item.epss);
  const percentileRaw = Number.parseFloat(item.percentile);
  if (Number.isNaN(score) || Number.isNaN(percentileRaw)) return null;

  return {
    cve: item.cve.toUpperCase(),
    score,
    probabilityPercent: Number((score * 100).toFixed(4)),
    percentile: Number((percentileRaw * 100).toFixed(2)),
    date: item.date,
    source: 'FIRST EPSS API (https://api.first.org/data/v1/epss)',
    cachedAt,
  };
}

export async function fetchEpssForCve(cveId: string): Promise<EpssData | null> {
  const id = cveId.trim().toUpperCase();
  const today = getTodayUtcDate();
  const cacheKey = `epss:current:${today}:${id}`;
  const cached = getCache<EpssData | null>(cacheKey);
  if (cached) return cached.value;

  const url = `${FIRST_EPSS_BASE_URL}?cve=${encodeURIComponent(id)}`;
  const data = await fetchJsonWithRetry<FirstEpssResponse>(url, {
    timeoutMs: 12_000,
    retries: 2,
  });

  const item = data.data?.[0];
  if (!item) {
    setCache(cacheKey, null, 60 * 60 * 1000);
    return null;
  }

  const now = new Date().toISOString();
  const parsed = toEpssData(item, now);
  setCache(cacheKey, parsed, TTL.EPSS_DAILY, { scoreDate: item.date });
  return parsed;
}

/**
 * Batch fetches EPSS scores for multiple CVEs in chunks (FIRST supports comma-separated CVEs).
 */
export async function fetchEpssBatch(cveIds: string[]): Promise<Map<string, EpssData>> {
  const result = new Map<string, EpssData>();
  const uniqueIds = Array.from(new Set(cveIds.map((id) => id.trim().toUpperCase()).filter(Boolean)));
  const today = getTodayUtcDate();
  const missing: string[] = [];

  for (const id of uniqueIds) {
    const cached = getCache<EpssData | null>(`epss:current:${today}:${id}`);
    if (cached) {
      if (cached.value) result.set(id, cached.value);
    } else {
      missing.push(id);
    }
  }

  // FIRST API accepts up to ~100 CVEs per request cleanly via query string.
  const chunkSize = 40;
  for (let i = 0; i < missing.length; i += chunkSize) {
    const chunk = missing.slice(i, i + chunkSize);
    const url = `${FIRST_EPSS_BASE_URL}?cve=${encodeURIComponent(chunk.join(','))}`;

    try {
      const data = await fetchJsonWithRetry<FirstEpssResponse>(url, {
        timeoutMs: 14_000,
        retries: 2,
      });

      const now = new Date().toISOString();
      const returnedIds = new Set<string>();

      for (const item of data.data ?? []) {
        const parsed = toEpssData(item, now);
        if (parsed) {
          returnedIds.add(parsed.cve);
          result.set(parsed.cve, parsed);
          setCache(`epss:current:${today}:${parsed.cve}`, parsed, TTL.EPSS_DAILY, { scoreDate: parsed.date });
        }
      }

      // Cache misses briefly so we don't repeatedly hammer FIRST for CVEs without EPSS scores.
      for (const id of chunk) {
        if (!returnedIds.has(id)) {
          setCache(`epss:current:${today}:${id}`, null, 60 * 60 * 1000);
        }
      }
    } catch {
      // Leave missing entries unavailable rather than inventing scores.
    }
  }

  return result;
}

export async function fetchEpssHistory(cveId: string): Promise<EpssHistoryData | null> {
  const id = cveId.trim().toUpperCase();
  const today = getTodayUtcDate();
  const cacheKey = `epss:history:v2:${today}:${id}`;
  const cached = getCache<EpssHistoryData | null>(cacheKey);
  if (cached) return cached.value;

  const url = `${FIRST_EPSS_BASE_URL}?cve=${encodeURIComponent(id)}&scope=time-series`;
  const data = await fetchJsonWithRetry<FirstEpssResponse>(url, {
    timeoutMs: 14_000,
    retries: 2,
  });

  const item = data.data?.[0];
  if (!item) {
    setCache(cacheKey, null, 60 * 60 * 1000);
    return null;
  }

  const rawTimeSeries = item['time-series'] ?? item.time_series ?? [];
  const rawSeries: EpssHistoryPoint[] = rawTimeSeries
    .map((pt) => {
      const epss = Number.parseFloat(pt.epss);
      const percentileRaw = Number.parseFloat(pt.percentile);
      if (Number.isNaN(epss) || Number.isNaN(percentileRaw)) return null;
      return {
        date: pt.date,
        epss,
        probabilityPercent: Number((epss * 100).toFixed(4)),
        percentile: Number((percentileRaw * 100).toFixed(2)),
      };
    })
    .filter((pt): pt is EpssHistoryPoint => pt !== null);

  // Also include the latest point if not already present.
  const latestScore = Number.parseFloat(item.epss);
  const latestPct = Number.parseFloat(item.percentile);
  if (!Number.isNaN(latestScore) && !Number.isNaN(latestPct) && !rawSeries.some((p) => p.date === item.date)) {
    rawSeries.push({
      date: item.date,
      epss: latestScore,
      probabilityPercent: Number((latestScore * 100).toFixed(4)),
      percentile: Number((latestPct * 100).toFixed(2)),
    });
  }

  rawSeries.sort((a, b) => a.date.localeCompare(b.date));
  const last30 = rawSeries.slice(-30);

  const history: EpssHistoryData = {
    cve: id,
    points: last30,
    source: 'FIRST EPSS API (scope=time-series)',
    cachedAt: new Date().toISOString(),
  };

  setCache(cacheKey, history, TTL.EPSS_DAILY, { scoreDate: item.date });
  return history;
}
