import type { CpeProductRecord } from '@/lib/types/vulnerability';
import { getCache, setCache, TTL } from '@/lib/services/cache';
import { fetchJsonWithRetry, getNvdHeaders } from '@/lib/services/httpClient';
import { parseCpeUri } from '@/lib/services/versionMatcher';

const NVD_CPE_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cpes/2.0';

interface NvdCpeApiResponse {
  totalResults: number;
  products?: Array<{
    cpe: {
      deprecated?: boolean;
      cpeName: string;
      cpeNameId?: string;
      lastModified?: string;
      titles?: Array<{ title: string; lang: string }>;
    };
  }>;
}

interface ProductAlias {
  match: RegExp;
  vendor: string;
  product: string;
  displayName: string;
  keyword: string;
}

// Well-known vendor:product mappings to make CPE lookup reliable and fast.
const PRODUCT_ALIASES: ProductAlias[] = [
  {
    match: /^(apache\s+http(\s+server)?|httpd|apache2)$/i,
    vendor: 'apache',
    product: 'http_server',
    displayName: 'Apache HTTP Server',
    keyword: 'apache http server',
  },
  {
    match: /^(apache\s+tomcat|tomcat)$/i,
    vendor: 'apache',
    product: 'tomcat',
    displayName: 'Apache Tomcat',
    keyword: 'apache tomcat',
  },
  {
    match: /^(nginx|f5\s+nginx)$/i,
    vendor: 'f5',
    product: 'nginx',
    displayName: 'Nginx',
    keyword: 'nginx',
  },
  {
    match: /^(microsoft\s+iis|iis|internet\s+information\s+services)$/i,
    vendor: 'microsoft',
    product: 'internet_information_services',
    displayName: 'Microsoft IIS',
    keyword: 'internet information services',
  },
  {
    match: /^openssl$/i,
    vendor: 'openssl',
    product: 'openssl',
    displayName: 'OpenSSL',
    keyword: 'openssl',
  },
  {
    match: /^(log4j|apache\s+log4j|log4j2)$/i,
    vendor: 'apache',
    product: 'log4j',
    displayName: 'Apache Log4j',
    keyword: 'apache log4j',
  },
  {
    match: /^openssh$/i,
    vendor: 'openbsd',
    product: 'openssh',
    displayName: 'OpenSSH',
    keyword: 'openssh',
  },
  {
    match: /^php$/i,
    vendor: 'php',
    product: 'php',
    displayName: 'PHP',
    keyword: 'php',
  },
  {
    match: /^wordpress$/i,
    vendor: 'wordpress',
    product: 'wordpress',
    displayName: 'WordPress',
    keyword: 'wordpress',
  },
  {
    match: /^jenkins$/i,
    vendor: 'jenkins',
    product: 'jenkins',
    displayName: 'Jenkins',
    keyword: 'jenkins',
  },
];

export function matchKnownProductAlias(productQuery: string): ProductAlias | null {
  const cleaned = productQuery.trim();
  return PRODUCT_ALIASES.find((alias) => alias.match.test(cleaned)) ?? null;
}

export async function searchCpes(
  productQuery: string,
  version?: string,
  resultsPerPage = 15
): Promise<{
  vendor: string;
  product: string;
  displayName: string;
  matchedCpe?: string;
  candidateCpes: CpeProductRecord[];
}> {
  const alias = matchKnownProductAlias(productQuery);
  const cacheKey = `cpe:${(alias ? `${alias.vendor}:${alias.product}` : productQuery.toLowerCase())}:${version ?? '*'}:${resultsPerPage}`;
  const cached = getCache<{
    vendor: string;
    product: string;
    displayName: string;
    matchedCpe?: string;
    candidateCpes: CpeProductRecord[];
  }>(cacheKey);

  if (cached) return cached.value;

  const params = new URLSearchParams();
  params.set('resultsPerPage', String(Math.min(resultsPerPage, 50)));

  if (alias && version) {
    params.set('cpeMatchString', `cpe:2.3:a:${alias.vendor}:${alias.product}:${version}:*:*:*:*:*:*:*`);
  } else if (alias) {
    params.set('cpeMatchString', `cpe:2.3:a:${alias.vendor}:${alias.product}:*:*:*:*:*:*:*:*`);
  } else {
    params.set('keywordSearch', version ? `${productQuery} ${version}` : productQuery);
  }

  let candidateCpes: CpeProductRecord[] = [];
  const url = `${NVD_CPE_BASE_URL}?${params.toString()}`;

  try {
    const data = await fetchJsonWithRetry<NvdCpeApiResponse>(url, {
      headers: getNvdHeaders(),
      timeoutMs: 15_000,
      retries: 1,
    });

    candidateCpes = (data.products ?? [])
      .map((item) => {
        const parsed = parseCpeUri(item.cpe.cpeName);
        const enTitle =
          item.cpe.titles?.find((t) => t.lang === 'en')?.title ??
          item.cpe.titles?.[0]?.title ??
          `${parsed.vendor} ${parsed.product} ${parsed.version === '*' ? '' : parsed.version}`.trim();
        return {
          cpeName: item.cpe.cpeName,
          cpeNameId: item.cpe.cpeNameId,
          vendor: parsed.vendor,
          product: parsed.product,
          version: parsed.version,
          title: enTitle,
          deprecated: item.cpe.deprecated,
          lastModified: item.cpe.lastModified,
        };
      })
      .filter((c) => !c.deprecated);
  } catch {
    // Graceful fallback: construct canonical CPE when alias is known and NVD CPE API is rate-limited
    candidateCpes = [];
  }

  // If alias + version produced no exact match (e.g. Nginx sometimes uses nginx:nginx in older CPEs), try keyword fallback
  if (candidateCpes.length === 0 && alias) {
    const canonicalCpe = version
      ? `cpe:2.3:a:${alias.vendor}:${alias.product}:${version}:*:*:*:*:*:*:*`
      : `cpe:2.3:a:${alias.vendor}:${alias.product}:*:*:*:*:*:*:*:*`;
    const result = {
      vendor: alias.vendor,
      product: alias.product,
      displayName: alias.displayName,
      matchedCpe: canonicalCpe,
      candidateCpes: [
        {
          cpeName: canonicalCpe,
          vendor: alias.vendor,
          product: alias.product,
          version: version ?? '*',
          title: `${alias.displayName}${version ? ` ${version}` : ''}`,
        },
      ],
    };
    setCache(cacheKey, result, TTL.NVD_CPE);
    return result;
  }

  const best =
    candidateCpes.find((c) => version && c.version === version) ??
    candidateCpes[0];

  const resolved = {
    vendor: best?.vendor ?? alias?.vendor ?? 'unknown',
    product: best?.product ?? alias?.product ?? productQuery.toLowerCase().replace(/\s+/g, '_'),
    displayName: alias?.displayName ?? best?.title ?? productQuery,
    matchedCpe: best?.cpeName,
    candidateCpes,
  };

  setCache(cacheKey, resolved, TTL.NVD_CPE);
  return resolved;
}

export const POPULAR_PRODUCTS = [
  { label: 'Apache HTTP Server', exampleVersion: '2.4.49', vendor: 'apache', product: 'http_server' },
  { label: 'Apache Tomcat', exampleVersion: '9.0.80', vendor: 'apache', product: 'tomcat' },
  { label: 'Nginx', exampleVersion: '1.24.0', vendor: 'f5', product: 'nginx' },
  { label: 'Microsoft IIS', exampleVersion: '10.0', vendor: 'microsoft', product: 'internet_information_services' },
  { label: 'OpenSSL', exampleVersion: '1.1.1k', vendor: 'openssl', product: 'openssl' },
  { label: 'Apache Log4j', exampleVersion: '2.14.1', vendor: 'apache', product: 'log4j' },
];
