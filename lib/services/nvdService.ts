import type {
  CpeMatchRange,
  CvssAssessment,
  CvssSeverity,
  CvssVersion,
  VulnerabilityReference,
} from '@/lib/types/vulnerability';
import { getCache, setCache, TTL } from '@/lib/services/cache';
import { fetchJsonWithRetry, getNvdHeaders } from '@/lib/services/httpClient';
import { formatCpeRangeLabel, parseCpeUri } from '@/lib/services/versionMatcher';

export const NVD_CVE_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

interface NvdCvssMetric {
  source: string;
  type: string;
  cvssData: Record<string, string | number | undefined>;
  baseSeverity?: string;
  exploitabilityScore?: number;
  impactScore?: number;
}

interface NvdCpeNode {
  operator?: string;
  negate?: boolean;
  cpeMatch?: Array<{
    vulnerable: boolean;
    criteria: string;
    matchCriteriaId?: string;
    versionStartIncluding?: string;
    versionStartExcluding?: string;
    versionEndIncluding?: string;
    versionEndExcluding?: string;
  }>;
}

export interface NvdRawCve {
  id: string;
  sourceIdentifier?: string;
  published: string;
  lastModified: string;
  vulnStatus: string;
  descriptions: Array<{ lang: string; value: string }>;
  metrics?: {
    cvssMetricV40?: NvdCvssMetric[];
    cvssMetricV31?: NvdCvssMetric[];
    cvssMetricV30?: NvdCvssMetric[];
    cvssMetricV2?: NvdCvssMetric[];
  };
  weaknesses?: Array<{
    source: string;
    type: string;
    description: Array<{ lang: string; value: string }>;
  }>;
  configurations?: Array<{
    nodes?: NvdCpeNode[];
  }>;
  references?: Array<{
    url: string;
    source?: string;
    tags?: string[];
  }>;
}

interface NvdCveApiResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  vulnerabilities?: Array<{ cve: NvdRawCve }>;
}

function normalizeSeverity(raw?: string | number | null): CvssSeverity {
  const s = String(raw ?? '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW' || s === 'NONE') {
    return s;
  }
  return 'UNKNOWN';
}

function mapCvssMetric(metric: NvdCvssMetric, version: CvssVersion): CvssAssessment {
  const data = metric.cvssData ?? {};
  const baseScore = typeof data.baseScore === 'number' ? data.baseScore : Number(data.baseScore ?? NaN);
  const severity = normalizeSeverity(data.baseSeverity ?? metric.baseSeverity);

  return {
    version,
    source: metric.source || 'Unknown source',
    type: metric.type || 'Primary',
    baseScore: Number.isNaN(baseScore) ? -1 : baseScore,
    severity,
    vectorString: String(data.vectorString ?? 'Unavailable'),
    attackVector: data.attackVector ? String(data.attackVector) : undefined,
    attackComplexity: data.attackComplexity ? String(data.attackComplexity) : undefined,
    privilegesRequired: data.privilegesRequired ? String(data.privilegesRequired) : undefined,
    userInteraction: data.userInteraction ? String(data.userInteraction) : undefined,
    scope: data.scope ? String(data.scope) : undefined,
    confidentialityImpact: data.confidentialityImpact ? String(data.confidentialityImpact) : undefined,
    integrityImpact: data.integrityImpact ? String(data.integrityImpact) : undefined,
    availabilityImpact: data.availabilityImpact ? String(data.availabilityImpact) : undefined,
    exploitabilityScore: metric.exploitabilityScore,
    impactScore: metric.impactScore,
    attackRequirements: data.attackRequirements ? String(data.attackRequirements) : undefined,
    vulnerableSystemConfidentiality: data.vulnConfidentialityImpact ? String(data.vulnConfidentialityImpact) : undefined,
    vulnerableSystemIntegrity: data.vulnIntegrityImpact ? String(data.vulnIntegrityImpact) : undefined,
    vulnerableSystemAvailability: data.vulnAvailabilityImpact ? String(data.vulnAvailabilityImpact) : undefined,
    subsequentSystemConfidentiality: data.subConfidentialityImpact ? String(data.subConfidentialityImpact) : undefined,
    subsequentSystemIntegrity: data.subIntegrityImpact ? String(data.subIntegrityImpact) : undefined,
    subsequentSystemAvailability: data.subAvailabilityImpact ? String(data.subAvailabilityImpact) : undefined,
    accessVector: data.accessVector ? String(data.accessVector) : undefined,
    accessComplexity: data.accessComplexity ? String(data.accessComplexity) : undefined,
    authentication: data.authentication ? String(data.authentication) : undefined,
    rawMetrics: data,
  };
}

/**
 * Extracts all CVSS assessments from NVD WITHOUT averaging or combining versions/sources.
 */
export function extractCvssAssessments(raw: NvdRawCve): CvssAssessment[] {
  const results: CvssAssessment[] = [];
  const m = raw.metrics;
  if (!m) return results;

  for (const item of m.cvssMetricV40 ?? []) results.push(mapCvssMetric(item, '4.0'));
  for (const item of m.cvssMetricV31 ?? []) results.push(mapCvssMetric(item, '3.1'));
  for (const item of m.cvssMetricV30 ?? []) results.push(mapCvssMetric(item, '3.0'));
  for (const item of m.cvssMetricV2 ?? []) results.push(mapCvssMetric(item, '2.0'));

  return results.filter((a) => a.baseScore >= 0);
}

/**
 * Selects the single authoritative primary CVSS record for table/priority display.
 * Preference order: v3.1 Primary > v4.0 Primary > v3.0 Primary > v2.0 Primary > first available.
 * Never averages or merges different versions.
 */
export function selectPrimaryCvss(assessments: CvssAssessment[]): CvssAssessment | null {
  if (assessments.length === 0) return null;
  const order: CvssVersion[] = ['3.1', '4.0', '3.0', '2.0'];
  for (const version of order) {
    const primary = assessments.find((a) => a.version === version && a.type === 'Primary');
    if (primary) return primary;
  }
  for (const version of order) {
    const anyMatch = assessments.find((a) => a.version === version);
    if (anyMatch) return anyMatch;
  }
  return assessments[0];
}

export function extractCweIds(raw: NvdRawCve): string[] {
  const ids = new Set<string>();
  for (const w of raw.weaknesses ?? []) {
    for (const d of w.description ?? []) {
      const value = d.value?.trim();
      if (value && /^CWE-\d+$/i.test(value)) {
        ids.add(value.toUpperCase());
      }
    }
  }
  return Array.from(ids);
}

export function extractCpeMatches(raw: NvdRawCve): CpeMatchRange[] {
  const matches: CpeMatchRange[] = [];
  const seen = new Set<string>();

  for (const config of raw.configurations ?? []) {
    for (const node of config.nodes ?? []) {
      for (const m of node.cpeMatch ?? []) {
        const parsed = parseCpeUri(m.criteria);
        const partial = {
          vulnerable: m.vulnerable,
          criteria: m.criteria,
          vendor: parsed.vendor,
          product: parsed.product,
          version: parsed.version,
          versionStartIncluding: m.versionStartIncluding,
          versionStartExcluding: m.versionStartExcluding,
          versionEndIncluding: m.versionEndIncluding,
          versionEndExcluding: m.versionEndExcluding,
        };
        const rangeLabel = formatCpeRangeLabel(partial);
        const dedupeKey = `${m.vulnerable}:${m.criteria}:${rangeLabel}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        matches.push({ ...partial, rangeLabel });
      }
    }
  }
  return matches;
}

export function extractReferences(raw: NvdRawCve): VulnerabilityReference[] {
  return (raw.references ?? []).map((ref) => ({
    url: ref.url,
    source: ref.source,
    tags: ref.tags ?? [],
  }));
}

export function extractDescription(raw: NvdRawCve): string {
  return (
    raw.descriptions?.find((d) => d.lang === 'en')?.value ??
    raw.descriptions?.[0]?.value ??
    'No description provided by NVD.'
  );
}

export async function fetchNvdCveById(cveId: string): Promise<{ cve: NvdRawCve; fetchedAt: string } | null> {
  const id = cveId.trim().toUpperCase();
  const cacheKey = `nvd:cve:${id}`;
  const cached = getCache<NvdRawCve>(cacheKey);
  if (cached) {
    return { cve: cached.value, fetchedAt: cached.cachedAt };
  }

  const url = `${NVD_CVE_BASE_URL}?cveId=${encodeURIComponent(id)}`;
  const data = await fetchJsonWithRetry<NvdCveApiResponse>(url, {
    headers: getNvdHeaders(),
    timeoutMs: 18_000,
    retries: 2,
  });

  const raw = data.vulnerabilities?.[0]?.cve ?? null;
  if (!raw) return null;

  const fetchedAt = setCache(cacheKey, raw, TTL.NVD_CVE);
  return { cve: raw, fetchedAt };
}

export async function searchNvdCves(options: {
  cpeName?: string;
  keywordSearch?: string;
  resultsPerPage?: number;
  startIndex?: number;
  fetchLatest?: boolean;
}): Promise<{ totalResults: number; cves: NvdRawCve[]; fetchedAt: string }> {
  const { cpeName, keywordSearch, resultsPerPage = 50, startIndex = 0, fetchLatest = false } = options;
  const effectivePageSize = Math.min(resultsPerPage, 100);
  const params = new URLSearchParams();
  if (cpeName) params.set('cpeName', cpeName);
  if (keywordSearch) params.set('keywordSearch', keywordSearch);
  params.set('resultsPerPage', String(effectivePageSize));
  params.set('startIndex', String(startIndex));

  const cacheKey = `nvd:search:${fetchLatest ? 'latest:' : ''}${params.toString()}`;
  const cached = getCache<{ totalResults: number; cves: NvdRawCve[] }>(cacheKey);
  if (cached) {
    return { ...cached.value, fetchedAt: cached.cachedAt };
  }

  const url = `${NVD_CVE_BASE_URL}?${params.toString()}`;
  let data = await fetchJsonWithRetry<NvdCveApiResponse>(url, {
    headers: getNvdHeaders(),
    timeoutMs: 20_000,
    retries: 2,
  });

  // NVD CVE 2.0 API returns results oldest-first by default. For keyword searches,
  // fetch the tail window so results match the newest-first view on nvd.nist.gov.
  if (
    fetchLatest &&
    startIndex === 0 &&
    data.totalResults > effectivePageSize
  ) {
    const tailIndex = Math.max(0, data.totalResults - effectivePageSize);
    const tailParams = new URLSearchParams(params);
    tailParams.set('startIndex', String(tailIndex));
    try {
      const tailData = await fetchJsonWithRetry<NvdCveApiResponse>(
        `${NVD_CVE_BASE_URL}?${tailParams.toString()}`,
        {
          headers: getNvdHeaders(),
          timeoutMs: 20_000,
          retries: 1,
        }
      );
      if (tailData.vulnerabilities && tailData.vulnerabilities.length > 0) {
        data = {
          ...tailData,
          vulnerabilities: [...tailData.vulnerabilities].reverse(),
        };
      }
    } catch {
      // Keep the initial page if the tail request fails or is rate-limited.
    }
  }

  const payload = {
    totalResults: data.totalResults ?? 0,
    cves: (data.vulnerabilities ?? []).map((v) => v.cve),
  };

  const fetchedAt = setCache(cacheKey, payload, TTL.NVD_SEARCH);
  return { ...payload, fetchedAt };
}
