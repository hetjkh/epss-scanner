import type { KevAssessment, KevEntry } from '@/lib/types/vulnerability';
import { getCache, setCache, TTL } from '@/lib/services/cache';
import { fetchJsonWithRetry } from '@/lib/services/httpClient';

export const CISA_KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

interface CisaKevFeedResponse {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: KevEntry[];
}

interface KevCatalogCache {
  catalogVersion: string;
  dateReleased: string;
  count: number;
  entries: KevEntry[];
  byCve: Map<string, KevEntry>;
}

const CACHE_KEY = 'cisa:kev:catalog';

export async function loadKevCatalog(): Promise<KevCatalogCache> {
  const cached = getCache<KevCatalogCache>(CACHE_KEY);
  if (cached) return cached.value;

  const data = await fetchJsonWithRetry<CisaKevFeedResponse>(CISA_KEV_FEED_URL, {
    timeoutMs: 20_000,
    retries: 2,
  });

  const byCve = new Map<string, KevEntry>();
  for (const entry of data.vulnerabilities ?? []) {
    if (entry.cveID) {
      byCve.set(entry.cveID.toUpperCase(), entry);
    }
  }

  const payload: KevCatalogCache = {
    catalogVersion: data.catalogVersion,
    dateReleased: data.dateReleased,
    count: data.count ?? byCve.size,
    entries: data.vulnerabilities ?? [],
    byCve,
  };

  setCache(CACHE_KEY, payload, TTL.KEV_FEED, { catalogVersion: data.catalogVersion });
  return payload;
}

export async function checkKevForCve(cveId: string): Promise<KevAssessment> {
  const id = cveId.trim().toUpperCase();
  try {
    const catalog = await loadKevCatalog();
    const entry = catalog.byCve.get(id) ?? null;

    if (entry) {
      return {
        listed: true,
        statusLabel: 'Confirmed in CISA KEV',
        entry,
        source: CISA_KEV_FEED_URL,
        catalogVersion: catalog.catalogVersion,
        catalogDateReleased: catalog.dateReleased,
        note: 'CISA has confirmed active exploitation of this vulnerability in the wild.',
      };
    }

    return {
      listed: false,
      statusLabel: 'Not listed in CISA KEV',
      entry: null,
      source: CISA_KEV_FEED_URL,
      catalogVersion: catalog.catalogVersion,
      catalogDateReleased: catalog.dateReleased,
      note: 'Not listed in CISA KEV. This does not prove the vulnerability has never been exploited.',
    };
  } catch {
    return {
      listed: false,
      statusLabel: 'KEV status unavailable',
      entry: null,
      source: CISA_KEV_FEED_URL,
      note: 'Unable to reach the CISA KEV feed at this time. Verify manually at cisa.gov.',
    };
  }
}

export async function queryKevCatalog(options: {
  search?: string;
  ransomware?: string;
  limit?: number;
  offset?: number;
}): Promise<{
  catalogVersion: string;
  dateReleased: string;
  totalCount: number;
  filteredCount: number;
  entries: KevEntry[];
}> {
  const catalog = await loadKevCatalog();
  const q = (options.search ?? '').trim().toLowerCase();
  const ransomware = (options.ransomware ?? '').trim().toLowerCase();

  let filtered = catalog.entries;

  if (q) {
    filtered = filtered.filter(
      (e) =>
        e.cveID.toLowerCase().includes(q) ||
        e.vendorProject.toLowerCase().includes(q) ||
        e.product.toLowerCase().includes(q) ||
        e.vulnerabilityName.toLowerCase().includes(q) ||
        e.shortDescription.toLowerCase().includes(q)
    );
  }

  if (ransomware === 'known') {
    filtered = filtered.filter((e) => (e.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known');
  }

  // Sort most recently added first
  const sorted = [...filtered].sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
  const offset = Math.max(0, options.offset ?? 0);
  const limit = Math.min(Math.max(1, options.limit ?? 50), 200);

  return {
    catalogVersion: catalog.catalogVersion,
    dateReleased: catalog.dateReleased,
    totalCount: catalog.count,
    filteredCount: sorted.length,
    entries: sorted.slice(offset, offset + limit),
  };
}
