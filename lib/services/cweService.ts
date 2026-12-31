import type { CweDetails } from '@/lib/types/vulnerability';
import { getCache, setCache, TTL } from '@/lib/services/cache';
import { fetchJsonWithRetry } from '@/lib/services/httpClient';
import { normalizeCweId } from '@/lib/utils';

const MITRE_CWE_API_BASE = 'https://cwe-api.mitre.org/api/v1/cwe/weakness';

interface MitreWeaknessResponse {
  Weaknesses?: Array<{
    ID: string;
    Name: string;
    Description?: string;
    ExtendedDescription?: string;
    CommonConsequences?: Array<{
      Scope?: string[];
      Impact?: string[];
      Note?: string;
    }>;
    PotentialMitigations?: Array<{
      Phase?: string[];
      Description?: string;
      Strategy?: string;
    }>;
    ModesOfIntroduction?: Array<{
      Phase?: string;
      Note?: string;
    }>;
  }>;
}

export async function fetchCweDetails(rawId: string): Promise<CweDetails> {
  const id = normalizeCweId(rawId);
  const numericMatch = id.match(/^CWE-(\d+)$/i);
  const numericId = numericMatch?.[1];
  const officialUrl = numericId
    ? `https://cwe.mitre.org/data/definitions/${numericId}.html`
    : 'https://cwe.mitre.org/';

  if (!numericId) {
    return {
      id,
      name: 'CWE not assigned',
      description: null,
      extendedDescription: null,
      rootCause: null,
      howItOccurs: null,
      potentialImpact: null,
      preventionMethods: [],
      officialUrl,
      source: 'MITRE CWE',
      available: false,
    };
  }

  const cacheKey = `cwe:${numericId}`;
  const cached = getCache<CweDetails>(cacheKey);
  if (cached) return cached.value;

  try {
    const apiUrl = `${MITRE_CWE_API_BASE}/${encodeURIComponent(numericId)}`;
    const data = await fetchJsonWithRetry<MitreWeaknessResponse>(apiUrl, {
      timeoutMs: 12_000,
      retries: 1,
    });

    const w = data.Weaknesses?.[0];
    if (!w) {
      const missing: CweDetails = {
        id,
        name: `${id} (Details unavailable from MITRE API)`,
        description: null,
        extendedDescription: null,
        rootCause: null,
        howItOccurs: null,
        potentialImpact: null,
        preventionMethods: [],
        officialUrl,
        source: 'MITRE CWE REST API (cwe-api.mitre.org)',
        available: false,
      };
      setCache(cacheKey, missing, 6 * 60 * 60 * 1000);
      return missing;
    }

    const impactItems = (w.CommonConsequences ?? [])
      .map((c) => {
        const scopes = c.Scope?.join(', ');
        const impacts = c.Impact?.join(', ');
        const note = c.Note;
        return [scopes ? `[${scopes}]` : '', impacts, note ? `— ${note}` : ''].filter(Boolean).join(' ');
      })
      .filter(Boolean);

    const preventionMethods = (w.PotentialMitigations ?? [])
      .map((m) => {
        const phase = m.Phase?.length ? `[${m.Phase.join(', ')}] ` : '';
        const strategy = m.Strategy ? `${m.Strategy}: ` : '';
        return `${phase}${strategy}${m.Description ?? ''}`.trim();
      })
      .filter(Boolean)
      .slice(0, 6);

    const introNotes = (w.ModesOfIntroduction ?? [])
      .map((m) => [m.Phase ? `${m.Phase}:` : '', m.Note ?? ''].filter(Boolean).join(' '))
      .filter(Boolean);

    const details: CweDetails = {
      id: `CWE-${w.ID}`,
      name: w.Name,
      description: w.Description ?? null,
      extendedDescription: w.ExtendedDescription ?? null,
      rootCause: w.Description ?? null,
      howItOccurs:
        introNotes.length > 0
          ? introNotes.join(' ')
          : w.ExtendedDescription ?? null,
      potentialImpact:
        impactItems.length > 0 ? impactItems.join(' • ') : null,
      preventionMethods,
      officialUrl,
      source: 'MITRE CWE REST API (cwe-api.mitre.org)',
      available: true,
    };

    setCache(cacheKey, details, TTL.CWE);
    return details;
  } catch {
    const unavailable: CweDetails = {
      id,
      name: id,
      description: null,
      extendedDescription: null,
      rootCause: null,
      howItOccurs: null,
      potentialImpact: null,
      preventionMethods: [],
      officialUrl,
      source: 'MITRE CWE (API unreachable)',
      available: false,
    };
    setCache(cacheKey, unavailable, 15 * 60 * 1000);
    return unavailable;
  }
}

export const COMMON_CWES = [
  'CWE-22',
  'CWE-78',
  'CWE-79',
  'CWE-89',
  'CWE-94',
  'CWE-119',
  'CWE-125',
  'CWE-200',
  'CWE-287',
  'CWE-306',
  'CWE-416',
  'CWE-434',
  'CWE-502',
  'CWE-611',
  'CWE-787',
  'CWE-918',
];
