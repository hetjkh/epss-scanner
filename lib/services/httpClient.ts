export class ExternalApiError extends Error {
  status?: number;
  url: string;
  retryable: boolean;

  constructor(message: string, url: string, status?: number, retryable = false) {
    super(message);
    this.name = 'ExternalApiError';
    this.url = url;
    this.status = status;
    this.retryable = retryable;
  }
}

interface FetchOptions extends RequestInit {
  timeoutMs?: number;
  retries?: number;
  retryDelayMs?: number;
}

// Simple per-host sliding-window rate limiter to respect NVD rate limits.
const hostLastTimestamps = new Map<string, number[]>();

async function acquireRateLimit(url: string): Promise<void> {
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return;
  }

  let windowMs = 1000;
  let maxRequests = 10;

  if (host === 'services.nvd.nist.gov') {
    const hasApiKey = Boolean(process.env.NVD_API_KEY && process.env.NVD_API_KEY.trim().length > 0);
    windowMs = 30_000;
    // NVD allows 5 req / 30s without key, 50 req / 30s with key. Stay slightly below limit.
    maxRequests = hasApiKey ? 45 : 4;
  } else if (host === 'api.first.org') {
    windowMs = 1000;
    maxRequests = 8;
  }

  const now = Date.now();
  const timestamps = (hostLastTimestamps.get(host) ?? []).filter((t) => now - t < windowMs);

  if (timestamps.length >= maxRequests) {
    const waitMs = Math.max(250, windowMs - (now - timestamps[0]) + 100);
    // Cap synchronous wait so API route handlers don't hang forever.
    if (waitMs <= 8000) {
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    } else {
      throw new ExternalApiError(
        `Rate limit reached for ${host}. Try again shortly or configure NVD_API_KEY in .env.local.`,
        url,
        429,
        true
      );
    }
  }

  const updated = (hostLastTimestamps.get(host) ?? []).filter((t) => Date.now() - t < windowMs);
  updated.push(Date.now());
  hostLastTimestamps.set(host, updated);
}

export function getNvdHeaders(): HeadersInit {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'VulnIntel-Platform/1.0',
  };
  const apiKey = process.env.NVD_API_KEY?.trim();
  if (apiKey) {
    headers.apiKey = apiKey;
  }
  return headers;
}

export async function fetchJsonWithRetry<T>(
  url: string,
  options: FetchOptions = {}
): Promise<T> {
  const {
    timeoutMs = 15_000,
    retries = 2,
    retryDelayMs = 800,
    headers,
    ...rest
  } = options;

  let lastError: unknown;

  for (let attempt = 0; attempt <= retries; attempt++) {
    await acquireRateLimit(url);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        ...rest,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'VulnIntel-Platform/1.0',
          ...(headers as Record<string, string> | undefined),
        },
        signal: controller.signal,
        cache: 'no-store',
      });

      clearTimeout(timer);

      if (response.ok) {
        return (await response.json()) as T;
      }

      const retryable = response.status === 429 || response.status >= 500;
      const bodyText = await response.text().catch(() => '');
      const error = new ExternalApiError(
        `HTTP ${response.status} from ${new URL(url).hostname}: ${bodyText.slice(0, 180) || response.statusText}`,
        url,
        response.status,
        retryable
      );

      if (!retryable || attempt === retries) {
        throw error;
      }
      lastError = error;
    } catch (err) {
      clearTimeout(timer);
      if (err instanceof ExternalApiError && !err.retryable) {
        throw err;
      }
      const isAbort = err instanceof Error && err.name === 'AbortError';
      lastError = isAbort
        ? new ExternalApiError(`Request timed out after ${timeoutMs}ms`, url, 504, true)
        : err;
      if (attempt === retries) break;
    }

    const backoff = retryDelayMs * Math.pow(2, attempt);
    await new Promise((resolve) => setTimeout(resolve, backoff));
  }

  if (lastError instanceof ExternalApiError) {
    throw lastError;
  }
  throw new ExternalApiError(
    lastError instanceof Error ? lastError.message : 'External API request failed',
    url,
    undefined,
    false
  );
}
