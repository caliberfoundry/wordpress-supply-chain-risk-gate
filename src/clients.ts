export type WpComponentType = 'plugin' | 'theme';

export interface WpOrgMetadata {
  found: boolean;
  name: string | null;
  slug: string;
  version: string | null;
  requiresWp: string | null;
  testedWp: string | null;
  requiresPhp: string | null;
  rating: number | null;
  numRatings: number | null;
  activeInstalls: number | null;
  downloaded: number | null;
  supportThreads: number | null;
  supportThreadsResolved: number | null;
  lastUpdatedRaw: string | null;
  contributorCount: number;
  homepage: string | null;
}

export interface WpVulnRecordRaw {
  uuid: string;
  name: string;
  operator: {
    min_version?: string | null;
    min_operator?: string | null;
    max_version?: string | null;
    max_operator?: string | null;
    unfixed?: string | null;
    closed?: string | null;
  };
  source?: Array<{
    id?: string;
    name?: string;
    link?: string;
    date?: string;
  }>;
  impact?: {
    cvss?: { score?: string | number; severity?: string };
    cvss3?: { score?: string | number; severity?: string };
    epss?: string | number | null;
    ssvc?: { kev?: boolean; kev_date?: string | null };
  };
}

export interface WpVulnerabilityFeed {
  found: boolean;
  closed: boolean;
  closedReason: string | null;
  closedDate: string | null;
  vulnerabilities: WpVulnRecordRaw[];
}

export interface OsvAdvisorySummary {
  id: string;
  summary: string | null;
  published: string | null;
}

const USER_AGENT = 'CaliberFoundry-WP-SupplyChain-Gate/1.0 (+https://caliberfoundry.com)';

export class UpstreamHttpError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = 'UpstreamHttpError';
  }
}

export async function fetchJsonWithRetry<T>(
  url: string,
  init: RequestInit = {},
  timeoutMs = 10_000,
  maxAttempts = 3
): Promise<{ status: number; data: T | null }> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await fetch(url, {
        ...init,
        headers: {
          Accept: 'application/json',
          'User-Agent': USER_AGENT,
          ...(init.headers ?? {}),
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (response.status === 404) {
        return { status: 404, data: null };
      }

      if (response.status === 429 || response.status >= 500) {
        throw new UpstreamHttpError(response.status, `Upstream ${url} returned HTTP ${response.status}`);
      }

      if (!response.ok) {
        throw new UpstreamHttpError(response.status, `Upstream ${url} returned HTTP ${response.status}`);
      }

      const data = (await response.json()) as T;
      return { status: response.status, data };
    } catch (err) {
      lastErr = err;
      const retryable =
        (err instanceof UpstreamHttpError && (err.status === 429 || err.status >= 500)) ||
        (err instanceof Error && err.name === 'AbortError') ||
        err instanceof TypeError;

      if (!retryable || attempt >= maxAttempts) {
        throw err;
      }
      const delayMs = Math.min(2500, 200 * 2 ** (attempt - 1)) + Math.floor(Math.random() * 150);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw lastErr;
}

export async function fetchWpOrgMetadata(
  type: WpComponentType,
  slug: string,
  timeoutMs = 10_000
): Promise<WpOrgMetadata> {
  const url =
    type === 'theme'
      ? `https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=${encodeURIComponent(slug)}`
      : `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=${encodeURIComponent(slug)}`;

  const res = await fetchJsonWithRetry<Record<string, unknown>>(url, { method: 'GET' }, timeoutMs);
  if (res.status === 404 || !res.data || typeof res.data !== 'object' || 'error' in res.data) {
    return {
      found: false,
      name: null,
      slug,
      version: null,
      requiresWp: null,
      testedWp: null,
      requiresPhp: null,
      rating: null,
      numRatings: null,
      activeInstalls: null,
      downloaded: null,
      supportThreads: null,
      supportThreadsResolved: null,
      lastUpdatedRaw: null,
      contributorCount: 0,
      homepage: null,
    };
  }

  const d = res.data;
  const contributors = d.contributors && typeof d.contributors === 'object' ? Object.keys(d.contributors).length : d.author ? 1 : 0;

  return {
    found: true,
    name: typeof d.name === 'string' ? d.name : null,
    slug: typeof d.slug === 'string' ? d.slug : slug,
    version: typeof d.version === 'string' ? d.version : null,
    requiresWp: typeof d.requires === 'string' ? d.requires : null,
    testedWp: typeof d.tested === 'string' ? d.tested : null,
    requiresPhp: typeof d.requires_php === 'string' ? d.requires_php : null,
    rating: typeof d.rating === 'number' ? d.rating : null,
    numRatings: typeof d.num_ratings === 'number' ? d.num_ratings : null,
    activeInstalls: typeof d.active_installs === 'number' ? d.active_installs : null,
    downloaded: typeof d.downloaded === 'number' ? d.downloaded : null,
    supportThreads: typeof d.support_threads === 'number' ? d.support_threads : null,
    supportThreadsResolved: typeof d.support_threads_resolved === 'number' ? d.support_threads_resolved : null,
    lastUpdatedRaw: typeof d.last_updated === 'string' ? d.last_updated : null,
    contributorCount: contributors,
    homepage: typeof d.homepage === 'string' ? d.homepage : null,
  };
}

export async function fetchWpVulnerabilityFeed(
  type: WpComponentType,
  slug: string,
  timeoutMs = 10_000
): Promise<WpVulnerabilityFeed> {
  const segment = type === 'theme' ? 'theme' : 'plugin';
  const url = `https://www.wpvulnerability.net/${segment}/${encodeURIComponent(slug)}/`;
  const res = await fetchJsonWithRetry<{
    error?: number;
    data?: {
      name?: string | null;
      closed?: number | string | null;
      closed_reason?: string | null;
      closed_date?: string | null;
      vulnerability?: WpVulnRecordRaw[] | null;
    } | null;
  }>(url, { method: 'GET' }, timeoutMs);

  const data = res.data?.data;
  if (!data || data.name === null) {
    return {
      found: false,
      closed: false,
      closedReason: null,
      closedDate: null,
      vulnerabilities: [],
    };
  }

  return {
    found: true,
    closed: Number(data.closed ?? 0) === 1,
    closedReason: typeof data.closed_reason === 'string' ? data.closed_reason : null,
    closedDate: typeof data.closed_date === 'string' ? data.closed_date : null,
    vulnerabilities: Array.isArray(data.vulnerability) ? data.vulnerability : [],
  };
}

export async function fetchOsvPackagist(
  composerPackage: string,
  version?: string,
  timeoutMs = 10_000
): Promise<OsvAdvisorySummary[]> {
  const body: Record<string, unknown> = {
    package: { name: composerPackage, ecosystem: 'Packagist' },
  };
  if (version) body.version = version;

  const res = await fetchJsonWithRetry<{
    vulns?: Array<{ id?: string; summary?: string; published?: string }>;
  }>(
    'https://api.osv.dev/v1/query',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
    timeoutMs
  );

  if (!res.data || !Array.isArray(res.data.vulns)) {
    return [];
  }

  return res.data.vulns
    .filter((v): v is { id: string; summary?: string; published?: string } => typeof v.id === 'string')
    .map((v) => ({
      id: v.id,
      summary: typeof v.summary === 'string' ? v.summary : null,
      published: typeof v.published === 'string' ? v.published : null,
    }));
}
