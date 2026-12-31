import type { CvssAssessment, EpssData } from '@/lib/types/vulnerability';
import { getCache, setCache } from '@/lib/services/cache';
import { fetchJsonWithRetry, getNvdHeaders } from '@/lib/services/httpClient';
import { loadKevCatalog } from '@/lib/services/kevService';
import { fetchEpssBatch } from '@/lib/services/epssService';
import {
  extractCvssAssessments,
  extractDescription,
  fetchNvdCveById,
  NVD_CVE_BASE_URL,
  selectPrimaryCvss,
  type NvdRawCve,
} from '@/lib/services/nvdService';

export type AlertsTab = 'kev' | 'recent' | 'advisories';

export interface AlertCveEnrichment {
  cveId: string;
  cvss: CvssAssessment | null;
  epss: EpssData | null;
  kevListed: boolean;
}

export interface AlertItem {
  id: string;
  source: 'CISA KEV' | 'NVD' | 'CISA Advisory' | 'CERT-In';
  title: string;
  summary: string;
  date: string;
  dueDate?: string;
  ransomware?: string;
  url?: string;
  advisoryCode?: string;
  linkedCves: AlertCveEnrichment[];
  hasCve: boolean;
}

export interface AlertsResponse {
  tab: AlertsTab;
  items: AlertItem[];
  fetchedAt: string;
  warnings: string[];
  sourceNote: string;
}

const CISA_ADVISORIES_RSS_URL = 'https://www.cisa.gov/cybersecurity-advisories/all.xml';
const CERT_IN_HOME_URL = 'https://www.cert-in.org.in/';
const ALERTS_TTL = 15 * 60 * 1000; // 15 minutes

function stripHtml(html: string): string {
  return html
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractCveIdsFromText(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d{4,}/gi) ?? [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

function parseRssItems(xml: string, maxItems = 25): Array<{
  title: string;
  link: string;
  description: string;
  pubDate: string;
}> {
  const items: Array<{ title: string; link: string; description: string; pubDate: string }> = [];
  const blocks = xml.match(/<item[\s\S]*?<\/item>/gi) ?? [];

  for (const block of blocks.slice(0, maxItems)) {
    const title = stripHtml(block.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? '');
    const link = stripHtml(block.match(/<link[^>]*>([\s\S]*?)<\/link>/i)?.[1] ?? '');
    const description = stripHtml(
      block.match(/<description[^>]*>([\s\S]*?)<\/description>/i)?.[1] ?? ''
    );
    const pubDate = stripHtml(block.match(/<pubDate[^>]*>([\s\S]*?)<\/pubDate>/i)?.[1] ?? '');
    if (title) {
      items.push({ title, link, description, pubDate });
    }
  }
  return items;
}

function parseCertInAlerts(html: string): AlertItem[] {
  const results: AlertItem[] = [];
  const seen = new Set<string>();

  // Match CIVN-YYYY-NNNN or CIAD-YYYY-NNNN entries commonly rendered on cert-in.org.in homepage
  const regex =
    /(?:CERT-In\s+(?:Vulnerability\s+Note|Advisory)\s+)?((?:CIVN|CIAD)-\d{4}-\d{3,5})[\s\S]{0,400}?/gi;
  let match: RegExpExecArray | null;

  while ((match = regex.exec(html)) !== null && results.length < 15) {
    const code = match[1].toUpperCase();
    if (seen.has(code)) continue;
    seen.add(code);

    const snippet = stripHtml(html.slice(Math.max(0, match.index - 40), match.index + 320));
    const dateMatch = snippet.match(
      /(\b(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+\d{4}\b)/i
    );
    const cveIds = extractCveIdsFromText(snippet);
    const isAdvisory = code.startsWith('CIAD-');

    results.push({
      id: `certin-${code}`,
      source: 'CERT-In',
      advisoryCode: code,
      title: snippet
        .replace(code, '')
        .replace(/\(\s*(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+\d{4}\s*\)/i, '')
        .replace(/\bNEW\b/gi, '')
        .trim()
        .slice(0, 140) || `${isAdvisory ? 'CERT-In Advisory' : 'CERT-In Vulnerability Note'} ${code}`,
      summary: isAdvisory
        ? `Official CERT-In Advisory (${code}). Open CERT-In to view full vendor list and affected CVE IDs.`
        : `Official CERT-In Vulnerability Note (${code}). Check CERT-In for affected product versions and patches.`,
      date: dateMatch ? dateMatch[1] : new Date().toISOString().slice(0, 10),
      url: `https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=${encodeURIComponent(code)}`,
      linkedCves: cveIds.map((cveId) => ({ cveId, cvss: null, epss: null, kevListed: false })),
      hasCve: cveIds.length > 0,
    });
  }

  return results;
}

async function fetchTextWithTimeout(url: string, timeoutMs = 10_000): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'VulnIntel-Platform/1.0',
        Accept: 'application/xml,text/xml,text/html,*/*',
      },
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

async function getKevAlerts(): Promise<AlertsResponse> {
  const cacheKey = 'alerts:kev:v1';
  const cached = getCache<AlertsResponse>(cacheKey);
  if (cached) return cached.value;

  const warnings: string[] = [];
  const catalog = await loadKevCatalog();
  const latest = [...catalog.entries]
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 20);

  const cveIds = latest.map((e) => e.cveID.toUpperCase());
  const epssMap = await fetchEpssBatch(cveIds);

  // Enrich the top 6 with NVD CVSS gently (respecting NVD rate limit without API key)
  const nvdCvssMap = new Map<string, CvssAssessment | null>();
  const nvdLimit = process.env.NVD_API_KEY?.trim() ? 15 : 4;
  for (const id of cveIds.slice(0, nvdLimit)) {
    try {
      const nvd = await fetchNvdCveById(id);
      if (nvd) {
        nvdCvssMap.set(id, selectPrimaryCvss(extractCvssAssessments(nvd.cve)));
      }
    } catch {
      // Skip silently if rate-limited; missing CVSS stays null
    }
  }

  if (nvdLimit < cveIds.length) {
    warnings.push(
      `Showing live CVSS scores for the top ${nvdLimit} newest KEV alerts to respect NVD public rate limits (add NVD_API_KEY to enrich more). EPSS is loaded for all ${cveIds.length}.`
    );
  }

  const items: AlertItem[] = latest.map((entry) => {
    const id = entry.cveID.toUpperCase();
    return {
      id: `kev-${id}`,
      source: 'CISA KEV',
      title: entry.vulnerabilityName,
      summary: entry.shortDescription || entry.requiredAction,
      date: entry.dateAdded,
      dueDate: entry.dueDate,
      ransomware: entry.knownRansomwareCampaignUse,
      url: `https://nvd.nist.gov/vuln/detail/${id}`,
      linkedCves: [
        {
          cveId: id,
          cvss: nvdCvssMap.get(id) ?? null,
          epss: epssMap.get(id) ?? null,
          kevListed: true,
        },
      ],
      hasCve: true,
    };
  });

  const payload: AlertsResponse = {
    tab: 'kev',
    items,
    fetchedAt: new Date().toISOString(),
    warnings,
    sourceNote: `CISA KEV Catalog v${catalog.catalogVersion} · Enriched with FIRST EPSS & NVD CVSS.`,
  };

  setCache(cacheKey, payload, ALERTS_TTL);
  return payload;
}

async function getRecentNvdAlerts(): Promise<AlertsResponse> {
  const cacheKey = 'alerts:recent:v1';
  const cached = getCache<AlertsResponse>(cacheKey);
  if (cached) return cached.value;

  const warnings: string[] = [];
  const end = new Date();
  const start = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
  const pubStartDate = start.toISOString();
  const pubEndDate = end.toISOString();

  const url = `${NVD_CVE_BASE_URL}?pubStartDate=${encodeURIComponent(pubStartDate)}&pubEndDate=${encodeURIComponent(pubEndDate)}&resultsPerPage=25`;

  let rawCves: NvdRawCve[] = [];
  try {
    const data = await fetchJsonWithRetry<{ vulnerabilities?: Array<{ cve: NvdRawCve }> }>(url, {
      headers: getNvdHeaders(),
      timeoutMs: 18_000,
      retries: 1,
    });
    rawCves = (data.vulnerabilities ?? []).map((v) => v.cve);
  } catch (err) {
    warnings.push(
      err instanceof Error ? err.message : 'Unable to reach NVD recent CVEs endpoint.'
    );
  }

  rawCves.sort((a, b) => b.published.localeCompare(a.published));
  const cveIds = rawCves.map((c) => c.id.toUpperCase());

  const [epssMap, kevCatalog] = await Promise.all([
    fetchEpssBatch(cveIds),
    loadKevCatalog().catch(() => null),
  ]);

  const items: AlertItem[] = rawCves.map((raw) => {
    const id = raw.id.toUpperCase();
    const desc = extractDescription(raw);
    const firstSentence = desc.split(/(?<=[.!?])\s+/)[0] ?? id;
    const title = firstSentence.length > 115 ? `${firstSentence.slice(0, 112)}...` : firstSentence;

    return {
      id: `nvd-${id}`,
      source: 'NVD',
      title,
      summary: desc,
      date: raw.published,
      url: `https://nvd.nist.gov/vuln/detail/${id}`,
      linkedCves: [
        {
          cveId: id,
          cvss: selectPrimaryCvss(extractCvssAssessments(raw)),
          epss: epssMap.get(id) ?? null,
          kevListed: Boolean(kevCatalog?.byCve.has(id)),
        },
      ],
      hasCve: true,
    };
  });

  const payload: AlertsResponse = {
    tab: 'recent',
    items,
    fetchedAt: new Date().toISOString(),
    warnings,
    sourceNote: 'NVD CVE 2.0 (Published in the last 7 days) + FIRST EPSS + CISA KEV.',
  };

  setCache(cacheKey, payload, ALERTS_TTL);
  return payload;
}

async function getAdvisoryAlerts(): Promise<AlertsResponse> {
  const cacheKey = 'alerts:advisories:v1';
  const cached = getCache<AlertsResponse>(cacheKey);
  if (cached) return cached.value;

  const warnings: string[] = [];
  const combined: AlertItem[] = [];

  const [cisaResult, certInResult, kevCatalog] = await Promise.allSettled([
    fetchTextWithTimeout(CISA_ADVISORIES_RSS_URL, 10_000),
    fetchTextWithTimeout(CERT_IN_HOME_URL, 8_000),
    loadKevCatalog(),
  ]);

  const kevMap = kevCatalog.status === 'fulfilled' ? kevCatalog.value.byCve : null;

  if (certInResult.status === 'fulfilled') {
    const certItems = parseCertInAlerts(certInResult.value);
    if (certItems.length > 0) {
      combined.push(...certItems);
    } else {
      warnings.push(
        'CERT-In page responded, but no CIVN/CIAD entries matched automatically. Visit cert-in.org.in directly for regional bulletins.'
      );
    }
  } else {
    warnings.push(
      'CERT-In (cert-in.org.in) could not be reached from this server. Showing live CISA Cybersecurity Advisories.'
    );
  }

  if (cisaResult.status === 'fulfilled') {
    const rssItems = parseRssItems(cisaResult.value, 20);
    for (const rss of rssItems) {
      const cves = extractCveIdsFromText(`${rss.title} ${rss.description}`).slice(0, 6);
      combined.push({
        id: `cisa-adv-${Buffer.from(rss.link || rss.title).toString('base64').slice(0, 14)}`,
        source: 'CISA Advisory',
        title: rss.title,
        summary: rss.description || 'Official CISA Cybersecurity Advisory bulletin.',
        date: rss.pubDate || new Date().toISOString().slice(0, 10),
        url: rss.link || 'https://www.cisa.gov/news-events/cybersecurity-advisories',
        linkedCves: cves.map((cveId) => ({
          cveId,
          cvss: null,
          epss: null,
          kevListed: Boolean(kevMap?.has(cveId)),
        })),
        hasCve: cves.length > 0,
      });
    }
  } else {
    warnings.push('Unable to reach CISA Advisories RSS feed at this time.');
  }

  // Enrich any extracted CVEs with FIRST EPSS scores in one batched call
  const allCveIds = Array.from(
    new Set(combined.flatMap((item) => item.linkedCves.map((c) => c.cveId)))
  );
  if (allCveIds.length > 0) {
    const epssMap = await fetchEpssBatch(allCveIds);
    for (const item of combined) {
      item.linkedCves = item.linkedCves.map((c) => ({
        ...c,
        epss: epssMap.get(c.cveId) ?? null,
      }));
    }
  }

  const payload: AlertsResponse = {
    tab: 'advisories',
    items: combined,
    fetchedAt: new Date().toISOString(),
    warnings,
    sourceNote: 'Official CISA Cybersecurity Advisories & CERT-In (CIVN / CIAD) with extracted CVE links and FIRST EPSS.',
  };

  setCache(cacheKey, payload, ALERTS_TTL);
  return payload;
}

export async function getLatestAlerts(tab: AlertsTab): Promise<AlertsResponse> {
  if (tab === 'recent') return getRecentNvdAlerts();
  if (tab === 'advisories') return getAdvisoryAlerts();
  return getKevAlerts();
}
