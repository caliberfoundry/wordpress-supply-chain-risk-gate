const VALID_WP_SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;

export class InvalidWpSlugError extends Error {
  constructor(slug: string) {
    super(`Invalid WordPress component slug: ${slug}`);
    this.name = 'InvalidWpSlugError';
  }
}

/**
 * Validates a WordPress.org plugin or theme slug to prevent path traversal or query injection.
 */
export function validateWpSlug(rawSlug: string): string {
  const slug = rawSlug.trim().toLowerCase();
  if (!VALID_WP_SLUG_RE.test(slug) || slug.includes('..')) {
    throw new InvalidWpSlugError(rawSlug);
  }
  return slug;
}

interface ParsedVersion {
  nums: number[];
  preRank: number; // 0=dev, 1=alpha, 2=beta, 3=rc, 4=release
  preNum: number;
}

function parseVersion(raw: string): ParsedVersion {
  const cleaned = raw.trim().replace(/^v/i, '');
  const [corePart, ...restParts] = cleaned.split(/[-+]/);
  const nums = corePart
    .split('.')
    .map((seg) => {
      const m = seg.match(/^\d+/);
      return m ? Number(m[0]) : 0;
    });

  const suffix = restParts.join('-').toLowerCase();
  let preRank = 4;
  let preNum = 0;

  if (suffix) {
    if (/dev|nightly/i.test(suffix)) preRank = 0;
    else if (/alpha|\ba\d*/i.test(suffix)) preRank = 1;
    else if (/beta|\bb\d*/i.test(suffix)) preRank = 2;
    else if (/rc/i.test(suffix)) preRank = 3;
    const numMatch = suffix.match(/(\d+)/);
    if (numMatch) preNum = Number(numMatch[1]);
  } else {
    const inlinePre = cleaned.match(/\d+(alpha|beta|rc)(\d*)$/i);
    if (inlinePre) {
      const tag = inlinePre[1].toLowerCase();
      preRank = tag === 'alpha' ? 1 : tag === 'beta' ? 2 : 3;
      preNum = inlinePre[2] ? Number(inlinePre[2]) : 0;
    }
  }

  return { nums, preRank, preNum };
}

/**
 * Compares two WordPress plugin/theme version strings (-1 if a < b, 0 if equal, 1 if a > b).
 */
export function compareWpVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const maxLen = Math.max(pa.nums.length, pb.nums.length);

  for (let i = 0; i < maxLen; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }

  if (pa.preRank !== pb.preRank) return pa.preRank < pb.preRank ? -1 : 1;
  if (pa.preNum !== pb.preNum) return pa.preNum < pb.preNum ? -1 : 1;
  return 0;
}

export interface VersionRangeOperator {
  min_version?: string | null;
  min_operator?: string | null;
  max_version?: string | null;
  max_operator?: string | null;
  unfixed?: string | null;
}

function satisfiesBound(version: string, op: string | null | undefined, bound: string | null | undefined): boolean {
  if (!bound || !op) return true;
  const cmp = compareWpVersions(version, bound);
  switch (op.toLowerCase()) {
    case 'lt':
      return cmp < 0;
    case 'le':
    case 'lte':
      return cmp <= 0;
    case 'gt':
      return cmp > 0;
    case 'ge':
    case 'gte':
      return cmp >= 0;
    case 'eq':
      return cmp === 0;
    default:
      return false;
  }
}

/**
 * Evaluates whether a specific version falls inside a WPVulnerability operator range.
 */
export function isVersionAffected(version: string, op: VersionRangeOperator): boolean {
  if (op.unfixed === '1' && !op.max_version) {
    return satisfiesBound(version, op.min_operator ?? 'ge', op.min_version);
  }
  if (!op.max_version && !op.min_version) {
    return op.unfixed === '1';
  }
  const minOk = satisfiesBound(version, op.min_operator ?? 'ge', op.min_version);
  const maxOk = satisfiesBound(version, op.max_operator ?? 'lt', op.max_version);
  return minOk && maxOk;
}
