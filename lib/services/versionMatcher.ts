import type { CpeMatchRange, VersionMatchStatus } from '@/lib/types/vulnerability';

interface ParsedVersion {
  nums: number[];
  suffix: string;
}

function parseVersionParts(version: string): ParsedVersion | null {
  const cleaned = version.trim().replace(/^v/i, '');
  if (!cleaned || cleaned === '*' || cleaned === '-') return null;

  const match = cleaned.match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!match) return null;

  const nums = match[1].split('.').map((part) => Number.parseInt(part, 10));
  if (nums.some((n) => Number.isNaN(n))) return null;

  return {
    nums,
    suffix: (match[2] ?? '').trim().toLowerCase(),
  };
}

/**
 * Compares two version strings. Returns -1 if a < b, 0 if equal, 1 if a > b, or null if incomparable.
 */
export function compareVersions(a: string, b: string): number | null {
  const pa = parseVersionParts(a);
  const pb = parseVersionParts(b);
  if (!pa || !pb) return null;

  const maxLen = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < maxLen; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na < nb) return -1;
    if (na > nb) return 1;
  }

  if (pa.suffix === pb.suffix) return 0;
  // Handle patch letters such as OpenSSL 1.1.1k vs 1.1.1l
  if (pa.suffix && pb.suffix) {
    if (pa.suffix < pb.suffix) return -1;
    if (pa.suffix > pb.suffix) return 1;
    return 0;
  }
  // A plain release like 1.1.1 is generally earlier than 1.1.1a, while -rc/-alpha is earlier.
  const isPre = (s: string) => /alpha|beta|rc|pre|dev|snapshot/.test(s);
  if (pa.suffix && isPre(pa.suffix)) return -1;
  if (pb.suffix && isPre(pb.suffix)) return 1;
  if (pa.suffix && !pb.suffix) return 1;
  if (!pa.suffix && pb.suffix) return -1;
  return 0;
}

export function formatCpeRangeLabel(range: Omit<CpeMatchRange, 'rangeLabel'>): string {
  const bounds: string[] = [];
  if (range.versionStartIncluding) bounds.push(`>= ${range.versionStartIncluding}`);
  if (range.versionStartExcluding) bounds.push(`> ${range.versionStartExcluding}`);
  if (range.versionEndIncluding) bounds.push(`<= ${range.versionEndIncluding}`);
  if (range.versionEndExcluding) bounds.push(`< ${range.versionEndExcluding}`);

  if (bounds.length > 0) {
    return `${range.vendor}:${range.product} (${bounds.join(' and ')})`;
  }
  if (range.version && range.version !== '*' && range.version !== '-') {
    return `${range.vendor}:${range.product} ${range.version}`;
  }
  return `${range.vendor}:${range.product} (unspecified / all versions)`;
}

export function parseCpeUri(cpe: string): {
  vendor: string;
  product: string;
  version: string;
} {
  // cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*
  const parts = cpe.split(':');
  return {
    vendor: parts[3] && parts[3] !== '*' ? parts[3] : 'unknown',
    product: parts[4] && parts[4] !== '*' ? parts[4] : 'unknown',
    version: parts[5] ?? '*',
  };
}

export function isVersionInRange(version: string, match: CpeMatchRange): boolean | null {
  if (!match.vulnerable) return false;

  const hasRangeBounds = Boolean(
    match.versionStartIncluding ||
      match.versionStartExcluding ||
      match.versionEndIncluding ||
      match.versionEndExcluding
  );

  if (!hasRangeBounds) {
    if (match.version === '*' || match.version === '') return null; // broad wildcard, treat as potential
    if (match.version === '-') return false;
    const cmp = compareVersions(version, match.version);
    if (cmp === null) return match.version.toLowerCase() === version.toLowerCase();
    return cmp === 0;
  }

  let comparable = true;

  if (match.versionStartIncluding) {
    const cmp = compareVersions(version, match.versionStartIncluding);
    if (cmp === null) comparable = false;
    else if (cmp < 0) return false;
  }

  if (match.versionStartExcluding) {
    const cmp = compareVersions(version, match.versionStartExcluding);
    if (cmp === null) comparable = false;
    else if (cmp <= 0) return false;
  }

  if (match.versionEndIncluding) {
    const cmp = compareVersions(version, match.versionEndIncluding);
    if (cmp === null) comparable = false;
    else if (cmp > 0) return false;
  }

  if (match.versionEndExcluding) {
    const cmp = compareVersions(version, match.versionEndExcluding);
    if (cmp === null) comparable = false;
    else if (cmp >= 0) return false;
  }

  return comparable ? true : null;
}

export function evaluateVersionMatch(
  matches: CpeMatchRange[],
  target?: { vendor?: string; product?: string; version?: string }
): { status: VersionMatchStatus; reason: string; matchingRanges: CpeMatchRange[] } {
  if (!target?.version) {
    return {
      status: matches.length > 0 ? 'potential' : 'unverified',
      reason:
        matches.length > 0
          ? 'No specific version was supplied; verify your deployed version against the NVD CPE applicability ranges.'
          : 'No CPE applicability records were returned by NVD for this CVE.',
      matchingRanges: matches.filter((m) => m.vulnerable),
    };
  }

  const vendorFilter = target.vendor?.toLowerCase();
  const productFilter = target.product?.toLowerCase();

  const relevant = matches.filter((m) => {
    if (!m.vulnerable) return false;
    if (productFilter && m.product.toLowerCase() !== productFilter) return false;
    if (vendorFilter && m.vendor.toLowerCase() !== vendorFilter) return false;
    return true;
  });

  if (relevant.length === 0) {
    // Try looser product-only check
    const loose = productFilter
      ? matches.filter((m) => m.vulnerable && m.product.toLowerCase().includes(productFilter))
      : matches.filter((m) => m.vulnerable);
    if (loose.length === 0) {
      return {
        status: 'unverified',
        reason: `No vulnerable CPE range for ${target.product ?? 'this product'} matched version ${target.version}. Manual verification recommended.`,
        matchingRanges: [],
      };
    }
    return {
      status: 'potential',
      reason: `Matched related product CPE entries, but exact vendor/product alignment for ${target.version} could not be confirmed.`,
      matchingRanges: loose,
    };
  }

  const exactHits: CpeMatchRange[] = [];
  const wildcardHits: CpeMatchRange[] = [];

  for (const m of relevant) {
    const result = isVersionInRange(target.version, m);
    if (result === true) {
      exactHits.push(m);
    } else if (result === null) {
      wildcardHits.push(m);
    }
  }

  if (exactHits.length > 0) {
    return {
      status: 'confirmed',
      reason: `Version ${target.version} falls within ${exactHits.length} confirmed NVD vulnerable CPE range(s): ${exactHits[0].rangeLabel}.`,
      matchingRanges: exactHits,
    };
  }

  if (wildcardHits.length > 0) {
    return {
      status: 'potential',
      reason: `NVD lists a wildcard CPE version (*) for ${target.product}. Confirm whether ${target.version} is impacted using vendor advisories.`,
      matchingRanges: wildcardHits,
    };
  }

  return {
    status: 'unverified',
    reason: `Version ${target.version} does not fall inside the explicit vulnerable CPE ranges listed by NVD for this CVE.`,
    matchingRanges: [],
  };
}

export function extractFixedVersions(matches: CpeMatchRange[]): string[] {
  const fixed = new Set<string>();
  for (const m of matches) {
    if (!m.vulnerable) continue;
    if (m.versionEndExcluding) {
      fixed.add(`${m.vendor} ${m.product} >= ${m.versionEndExcluding}`);
    }
  }
  return Array.from(fixed);
}
