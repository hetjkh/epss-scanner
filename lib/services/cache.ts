interface CacheEntry<T> {
  value: T;
  expiresAt: number;
  cachedAt: string;
  meta?: Record<string, string | number | undefined>;
}

const store = new Map<string, CacheEntry<unknown>>();
const MAX_CACHE_ENTRIES = 500;

export function getCache<T>(key: string): { value: T; cachedAt: string; meta?: Record<string, string | number | undefined> } | null {
  const entry = store.get(key) as CacheEntry<T> | undefined;
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    store.delete(key);
    return null;
  }
  return {
    value: entry.value,
    cachedAt: entry.cachedAt,
    meta: entry.meta,
  };
}

export function setCache<T>(
  key: string,
  value: T,
  ttlMs: number,
  meta?: Record<string, string | number | undefined>
): string {
  if (store.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = store.keys().next().value;
    if (oldestKey) store.delete(oldestKey);
  }
  const cachedAt = new Date().toISOString();
  store.set(key, {
    value,
    expiresAt: Date.now() + ttlMs,
    cachedAt,
    meta,
  });
  return cachedAt;
}

export function getTodayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

export const TTL = {
  NVD_CVE: 30 * 60 * 1000, // 30 minutes
  NVD_SEARCH: 15 * 60 * 1000, // 15 minutes
  NVD_CPE: 60 * 60 * 1000, // 1 hour
  EPSS_DAILY: 24 * 60 * 60 * 1000, // 24 hours (EPSS updates daily)
  KEV_FEED: 6 * 60 * 60 * 1000, // 6 hours
  CWE: 7 * 24 * 60 * 60 * 1000, // 7 days
};
