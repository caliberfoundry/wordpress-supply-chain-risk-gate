import {
  fetchOsvPackagist,
  fetchWpOrgMetadata,
  fetchWpVulnerabilityFeed,
  type OsvAdvisorySummary,
  type WpComponentType,
  type WpOrgMetadata,
  type WpVulnerabilityFeed,
  type WpVulnRecordRaw,
} from './clients.js';
import { compareWpVersions, isVersionAffected, validateWpSlug } from './semver.js';

export type GateDecision = 'PASS' | 'MONITOR' | 'ACT_NOW' | 'BLOCK';

export interface WpAuditInputItem {
  slug: string;
  type?: WpComponentType;
  installedVersion?: string;
  composerPackage?: string;
  wordpressCoreVersion?: string;
  includeVulnerabilityDetails?: boolean;
  timeoutMs?: number;
}

export interface NormalizedVulnerability {
  uuid: string;
  name: string;
  cveIds: string[];
  cvssScore: number | null;
  severity: string | null;
  epss: number | null;
  kev: boolean;
  unfixed: boolean;
  fixedIn: string | null;
  affectsInstalled: boolean | null;
  sourceUrl: string | null;
}

export interface WpSupplyChainAuditReport {
  slug: string;
  type: WpComponentType;
  name: string | null;
  auditedAt: string;
  foundOnWpOrg: boolean;
  closedOnWpOrg: boolean;
  closedReason: string | null;
  gateDecision: GateDecision;
  riskScore: number;
  installedVersion: string | null;
  latestVersion: string | null;
  isOutdated: boolean | null;
  safeUpgradeVersion: string | null;
  affectingVulnCount: number;
  historicalVulnCount: number;
  unfixedVulnCount: number;
  kevCount: number;
  maxCvss: number | null;
  maxEpss: number | null;
  daysSinceUpdate: number | null;
  lastUpdated: string | null;
  testedWpCore: string | null;
  testedCoreDrift: boolean | null;
  activeInstalls: number | null;
  supportResolutionRate: number | null;
  contributorCount: number;
  osvAdvisories: OsvAdvisorySummary[];
  vulnerabilities: NormalizedVulnerability[];
  riskSignals: string[];
  recommendations: string[];
}

export interface AuditDeps {
  fetchWpOrgMetadata: typeof fetchWpOrgMetadata;
  fetchWpVulnerabilityFeed: typeof fetchWpVulnerabilityFeed;
  fetchOsvPackagist: typeof fetchOsvPackagist;
  nowMs?: number;
}

const DEFAULT_DEPS: AuditDeps = {
  fetchWpOrgMetadata,
  fetchWpVulnerabilityFeed,
  fetchOsvPackagist,
};

/**
 * Parses WordPress.org timestamps like "2026-11-24 2:05pm GMT" or "2026-11-12".
 */
export function parseWpLastUpdatedMs(raw: string | null): number | null {
  if (!raw) return null;
  const gmtMatch = raw.trim().match(/^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{1,2}):(\d{2})(am|pm)\s+GMT)?$/i);
  if (gmtMatch) {
    const year = Number(gmtMatch[1]);
    const month = Number(gmtMatch[2]) - 1;
    const day = Number(gmtMatch[3]);
    let hour = gmtMatch[4] ? Number(gmtMatch[4]) : 0;
    const minute = gmtMatch[5] ? Number(gmtMatch[5]) : 0;
    const ampm = gmtMatch[6]?.toLowerCase();
    if (ampm === 'pm' && hour < 12) hour += 12;
    if (ampm === 'am' && hour === 12) hour = 0;
    return Date.UTC(year, month, day, hour, minute, 0);
  }
  const parsed = Date.parse(raw);
  return Number.isNaN(parsed) ? null : parsed;
}

function normalizeVuln(raw: WpVulnRecordRaw, targetVersion: string | null): NormalizedVulnerability {
  const cveIds = (raw.source ?? [])
    .map((s) => s.id ?? '')
    .filter((id) => /^CVE-\d{4}-\d+$/i.test(id));

  const rawScore = raw.impact?.cvss3?.score ?? raw.impact?.cvss?.score;
  const cvssScore = rawScore !== undefined && rawScore !== null && !Number.isNaN(Number(rawScore)) ? Number(rawScore) : null;
  const severity = raw.impact?.cvss3?.severity ?? raw.impact?.cvss?.severity ?? null;
  const rawEpss = raw.impact?.epss;
  const epss = rawEpss !== undefined && rawEpss !== null && !Number.isNaN(Number(rawEpss)) ? Number(rawEpss) : null;
  const kev = Boolean(raw.impact?.ssvc?.kev);
  const unfixed = raw.operator?.unfixed === '1';
  const fixedIn =
    !unfixed && raw.operator?.max_operator === 'lt' && raw.operator?.max_version ? raw.operator.max_version : null;
  const affectsInstalled = targetVersion ? isVersionAffected(targetVersion, raw.operator ?? {}) : null;

  return {
    uuid: raw.uuid,
    name: raw.name,
    cveIds,
    cvssScore,
    severity,
    epss,
    kev,
    unfixed,
    fixedIn,
    affectsInstalled,
    sourceUrl: raw.source?.[0]?.link ?? null,
  };
}

/**
 * Computes a deterministic supply-chain risk report and GateDecision for a WordPress plugin or theme.
 */
export async function auditWpComponent(
  input: WpAuditInputItem,
  deps: AuditDeps = DEFAULT_DEPS
): Promise<WpSupplyChainAuditReport> {
  const slug = validateWpSlug(input.slug);
  const type: WpComponentType = input.type ?? 'plugin';
  const timeoutMs = input.timeoutMs ?? 10_000;
  const nowMs = deps.nowMs ?? Date.now();

  const [wpOrg, wpVuln, osvAdvisories] = await Promise.all([
    deps.fetchWpOrgMetadata(type, slug, timeoutMs),
    deps.fetchWpVulnerabilityFeed(type, slug, timeoutMs),
    input.composerPackage ? deps.fetchOsvPackagist(input.composerPackage, input.installedVersion, timeoutMs) : Promise.resolve([]),
  ]);

  const installedVersion = input.installedVersion?.trim() || null;
  const latestVersion = wpOrg.version;
  const evaluationVersion = installedVersion ?? latestVersion;

  const isOutdated =
    installedVersion && latestVersion ? compareWpVersions(installedVersion, latestVersion) < 0 : null;

  const normalizedVulns = wpVuln.vulnerabilities.map((v) => normalizeVuln(v, evaluationVersion));
  const affectingVulns = normalizedVulns.filter((v) => v.affectsInstalled === true || (v.unfixed && !v.fixedIn));
  const unfixedVulnCount = affectingVulns.filter((v) => v.unfixed).length;
  const kevCount = affectingVulns.filter((v) => v.kev).length;

  const cvssValues = affectingVulns.map((v) => v.cvssScore).filter((n): n is number => n !== null);
  const maxCvss = cvssValues.length > 0 ? Math.max(...cvssValues) : null;
  const epssValues = affectingVulns.map((v) => v.epss).filter((n): n is number => n !== null);
  const maxEpss = epssValues.length > 0 ? Math.max(...epssValues) : null;

  const updatedMs = parseWpLastUpdatedMs(wpOrg.lastUpdatedRaw);
  const daysSinceUpdate = updatedMs !== null ? Math.max(0, Math.floor((nowMs - updatedMs) / 86_400_000)) : null;

  const supportResolutionRate =
    wpOrg.supportThreads !== null && wpOrg.supportThreads > 0 && wpOrg.supportThreadsResolved !== null
      ? Number((wpOrg.supportThreadsResolved / wpOrg.supportThreads).toFixed(2))
      : null;

  const testedCoreDrift =
    input.wordpressCoreVersion && wpOrg.testedWp
      ? compareWpVersions(wpOrg.testedWp, input.wordpressCoreVersion) < 0
      : null;

  let riskScore = 0;
  const riskSignals: string[] = [];
  const recommendations: string[] = [];

  if (wpVuln.closed) {
    riskScore += 55;
    riskSignals.push(`Closed on WordPress.org (${wpVuln.closedReason ?? 'reason undisclosed'})`);
    recommendations.push('Remove or replace immediately; component is closed in the WordPress.org directory.');
  } else if (!wpOrg.found) {
    riskScore += 15;
    riskSignals.push('Not found on WordPress.org directory (private, custom, or removed slug)');
  }

  if (affectingVulns.length > 0) {
    riskScore += Math.min(45, affectingVulns.length * 18);
    if (maxCvss !== null && maxCvss >= 9.0) riskScore += 25;
    else if (maxCvss !== null && maxCvss >= 7.0) riskScore += 15;
    if (kevCount > 0) riskScore += 30;
    if (unfixedVulnCount > 0) riskScore += 25;

    riskSignals.push(
      `${affectingVulns.length} affecting vulnerability(ies) (max CVSS ${maxCvss ?? 'N/A'}, KEV: ${kevCount}, unfixed: ${unfixedVulnCount})`
    );
  }

  if (osvAdvisories.length > 0) {
    riskScore += Math.min(25, osvAdvisories.length * 12);
    riskSignals.push(`${osvAdvisories.length} Packagist advisory(ies) via OSV.dev`);
  }

  if (daysSinceUpdate !== null) {
    if (daysSinceUpdate > 730) {
      riskScore += 25;
      riskSignals.push(`Abandoned signal: last updated ${daysSinceUpdate} days ago (>2 years)`);
      recommendations.push('Plan migration to an actively maintained alternative.');
    } else if (daysSinceUpdate > 365) {
      riskScore += 15;
      riskSignals.push(`Stale maintenance: last updated ${daysSinceUpdate} days ago (>1 year)`);
    }
  }

  if (testedCoreDrift) {
    riskScore += 8;
    riskSignals.push(`Tested up to WordPress ${wpOrg.testedWp} (< target ${input.wordpressCoreVersion})`);
  }

  if (supportResolutionRate !== null && wpOrg.supportThreads! >= 10 && supportResolutionRate < 0.25) {
    riskScore += 10;
    riskSignals.push(`Low support resolution rate (${Math.round(supportResolutionRate * 100)}%)`);
  }

  if (wpOrg.found && wpOrg.contributorCount <= 1 && (wpOrg.activeInstalls ?? 0) >= 50_000) {
    riskScore += 5;
    riskSignals.push('Single-maintainer bus factor on high-install component');
  }

  riskScore = Math.max(0, Math.min(100, riskScore));

  let gateDecision: GateDecision = 'PASS';
  if (wpVuln.closed || unfixedVulnCount > 0 || kevCount > 0 || (affectingVulns.length > 0 && (maxCvss ?? 0) >= 9.0)) {
    gateDecision = 'BLOCK';
  } else if (affectingVulns.length > 0 || osvAdvisories.length > 0 || riskScore >= 60) {
    gateDecision = 'ACT_NOW';
  } else if (riskScore >= 25) {
    gateDecision = 'MONITOR';
  }

  let safeUpgradeVersion: string | null = null;
  if (!wpVuln.closed && unfixedVulnCount === 0 && latestVersion) {
    const latestVulns = normalizedVulns.filter((v) => isVersionAffected(latestVersion, wpVuln.vulnerabilities.find((r) => r.uuid === v.uuid)?.operator ?? {}));
    if (latestVulns.length === 0) {
      safeUpgradeVersion = latestVersion;
      if (isOutdated && affectingVulns.length > 0) {
        recommendations.unshift(`Upgrade immediately from ${installedVersion} to ${latestVersion}.`);
      }
    }
  }

  if (recommendations.length === 0 && gateDecision === 'PASS') {
    recommendations.push('Safe to retain or deploy under routine patch monitoring.');
  }

  return {
    slug,
    type,
    name: wpOrg.name,
    auditedAt: new Date(nowMs).toISOString(),
    foundOnWpOrg: wpOrg.found,
    closedOnWpOrg: wpVuln.closed,
    closedReason: wpVuln.closedReason,
    gateDecision,
    riskScore,
    installedVersion,
    latestVersion,
    isOutdated,
    safeUpgradeVersion,
    affectingVulnCount: affectingVulns.length,
    historicalVulnCount: normalizedVulns.length,
    unfixedVulnCount,
    kevCount,
    maxCvss,
    maxEpss,
    daysSinceUpdate,
    lastUpdated: wpOrg.lastUpdatedRaw,
    testedWpCore: wpOrg.testedWp,
    testedCoreDrift,
    activeInstalls: wpOrg.activeInstalls,
    supportResolutionRate,
    contributorCount: wpOrg.contributorCount,
    osvAdvisories,
    vulnerabilities: input.includeVulnerabilityDetails === false ? [] : affectingVulns.length > 0 ? affectingVulns : normalizedVulns.slice(0, 5),
    riskSignals,
    recommendations,
  };
}
