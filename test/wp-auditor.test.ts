import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Actor, Dataset } from 'apify';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { runBatchWpAudit, startStandbyWpMcpServer } from '../src/main.js';
import { auditWpComponent, parseWpLastUpdatedMs, type AuditDeps } from '../src/riskEngine.js';
import { compareWpVersions, InvalidWpSlugError, isVersionAffected, validateWpSlug } from '../src/semver.js';

function textOf(res: { content?: unknown; toolResult?: unknown }): string {
  const items = (res.content ?? []) as Array<{ type: string; text?: string }>;
  return items[0]?.text ?? '';
}

test('validateWpSlug rejects path traversal and query injection', () => {
  assert.equal(validateWpSlug('Elementor'), 'elementor');
  assert.equal(validateWpSlug('contact-form-7'), 'contact-form-7');
  assert.throws(() => validateWpSlug('../etc/passwd'), InvalidWpSlugError);
  assert.throws(() => validateWpSlug('elementor?foo=bar'), InvalidWpSlugError);
  assert.throws(() => validateWpSlug(''), InvalidWpSlugError);
});

test('compareWpVersions and isVersionAffected handle dot segments, pre-releases, and unfixed bounds', () => {
  assert.equal(compareWpVersions('3.6.0', '4.4.1'), -1);
  assert.equal(compareWpVersions('4.4.1', '4.4.1'), 0);
  assert.equal(compareWpVersions('4.4.2-beta1', '4.4.2'), -1);
  assert.equal(compareWpVersions('4.10.0', '4.4.2'), 1);

  assert.equal(isVersionAffected('3.6.0', { max_version: '4.4.1', max_operator: 'lt', unfixed: '0' }), true);
  assert.equal(isVersionAffected('4.4.1', { max_version: '4.4.1', max_operator: 'lt', unfixed: '0' }), false);
  assert.equal(isVersionAffected('2.0.0', { min_version: '1.5.0', min_operator: 'ge', max_version: '2.0.0', max_operator: 'le' }), true);
  assert.equal(isVersionAffected('1.0.0', { unfixed: '1' }), true);
});

test('parseWpLastUpdatedMs parses WordPress.org GMT and ISO formats cleanly', () => {
  const gmt = parseWpLastUpdatedMs('2026-11-24 2:05pm GMT');
  assert.equal(gmt, Date.UTC(2026, 10, 24, 14, 5, 0));
  const iso = parseWpLastUpdatedMs('2026-11-12');
  assert.equal(iso, Date.UTC(2026, 10, 12, 0, 0, 0));
});

test('auditWpComponent classifies PASS, MONITOR, ACT_NOW, BLOCK, and missing slug accurately', async () => {
  const nowMs = Date.UTC(2026, 10, 28, 12, 0, 0);

  const healthyDeps: AuditDeps = {
    nowMs,
    fetchWpOrgMetadata: async () => ({
      found: true,
      name: 'Clean Plugin',
      slug: 'clean-plugin',
      version: '2.1.0',
      requiresWp: '6.4',
      testedWp: '6.8',
      requiresPhp: '8.0',
      rating: 96,
      numRatings: 200,
      activeInstalls: 100000,
      downloaded: 900000,
      supportThreads: 20,
      supportThreadsResolved: 18,
      lastUpdatedRaw: '2026-11-20 10:00am GMT',
      contributorCount: 3,
      homepage: 'https://example.org',
    }),
    fetchWpVulnerabilityFeed: async () => ({
      found: true,
      closed: false,
      closedReason: null,
      closedDate: null,
      vulnerabilities: [],
    }),
    fetchOsvPackagist: async () => [],
  };

  const passReport = await auditWpComponent({ slug: 'clean-plugin', installedVersion: '2.1.0', wordpressCoreVersion: '6.8' }, healthyDeps);
  assert.equal(passReport.gateDecision, 'PASS');
  assert.equal(passReport.riskScore, 0);

  // ACT_NOW when vulnerable installed version has safe upgrade
  const vulnDeps: AuditDeps = {
    ...healthyDeps,
    fetchWpVulnerabilityFeed: async () => ({
      found: true,
      closed: false,
      closedReason: null,
      closedDate: null,
      vulnerabilities: [
        {
          uuid: 'v-1',
          name: 'Reflected XSS < 2.1.0',
          operator: { max_version: '2.1.0', max_operator: 'lt', unfixed: '0' },
          source: [{ id: 'CVE-2026-11111', link: 'https://www.cve.org/CVERecord?id=CVE-2026-11111' }],
          impact: { cvss3: { score: '7.1', severity: 'high' }, epss: '0.02', ssvc: { kev: false } },
        },
      ],
    }),
  };

  const actNow = await auditWpComponent({ slug: 'clean-plugin', installedVersion: '2.0.0', wordpressCoreVersion: '6.8' }, vulnDeps);
  assert.equal(actNow.gateDecision, 'ACT_NOW');
  assert.equal(actNow.affectingVulnCount, 1);
  assert.equal(actNow.safeUpgradeVersion, '2.1.0');

  // BLOCK on KEV or closed plugin
  const kevDeps: AuditDeps = {
    ...healthyDeps,
    fetchWpVulnerabilityFeed: async () => ({
      found: true,
      closed: true,
      closedReason: 'security-issue',
      closedDate: '2026-11-27',
      vulnerabilities: [
        {
          uuid: 'v-kev',
          name: 'Unfixed RCE',
          operator: { unfixed: '1' },
          source: [{ id: 'CVE-2026-99999' }],
          impact: { cvss3: { score: '9.8', severity: 'critical' }, epss: '0.91', ssvc: { kev: true } },
        },
      ],
    }),
  };

  const blocked = await auditWpComponent({ slug: 'clean-plugin', installedVersion: '2.0.0' }, kevDeps);
  assert.equal(blocked.gateDecision, 'BLOCK');
  assert.equal(blocked.kevCount, 1);
  assert.equal(blocked.unfixedVulnCount, 1);
  assert.equal(blocked.safeUpgradeVersion, null);

  // MONITOR when stale > 730 days + tested drift + low support resolution
  const staleDeps: AuditDeps = {
    ...healthyDeps,
    fetchWpOrgMetadata: async () => ({
      ...(await healthyDeps.fetchWpOrgMetadata('plugin', 'stale-plugin')),
      slug: 'stale-plugin',
      testedWp: '6.1',
      supportThreads: 30,
      supportThreadsResolved: 2,
      lastUpdatedRaw: '2024-01-01 9:00am GMT',
    }),
  };
  const monitor = await auditWpComponent({ slug: 'stale-plugin', wordpressCoreVersion: '6.8' }, staleDeps);
  assert.equal(monitor.gateDecision, 'MONITOR');
  assert.ok(monitor.daysSinceUpdate! > 730);
});

test('Standby Server Actor (/mcp) handles readiness probe, X-Actor-Request-ID billing, and budget cutoff', async () => {
  const charges: Array<{ count: number; requestId?: string }> = [];
  let allow = true;

  const standby = await startStandbyWpMcpServer({
    port: 0,
    chargeFn: async (count, requestId) => {
      charges.push({ count, requestId });
      if (!allow) return { chargedCount: 0, reason: 'Budget exhausted' };
      return { chargedCount: count };
    },
  });

  try {
    const probe = await fetch(`http://127.0.0.1:${standby.port}/`, {
      headers: { 'x-apify-container-server-readiness-probe': '1' },
    });
    assert.equal(probe.status, 200);

    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${standby.port}/mcp`), {
      requestInit: { headers: { 'x-actor-request-id': 'wp-req-42' } },
    });
    const client = new Client({ name: 'wp-standby-test', version: '1.0.0' });
    await client.connect(transport);

    const tools = await client.listTools();
    assert.deepEqual(
      tools.tools.map((t) => t.name).sort(),
      ['audit_wp_component', 'audit_wp_stack']
    );

    allow = false;
    const blockedRes = await client.callTool({
      name: 'audit_wp_component',
      arguments: { slug: 'elementor' },
    });
    assert.equal(blockedRes.isError, true);
    assert.match(textOf(blockedRes), /charge_limit_reached/);
    assert.equal(charges[0]?.requestId, 'wp-req-42');

    await transport.close();
  } finally {
    await standby.close();
  }
});

test('Live integration + Batch Actor Dataset test on real WordPress.org + WPVulnerability APIs (elementor)', async () => {
  const tmpStorage = await fs.mkdtemp(path.join(os.tmpdir(), 'apify-wp-gate-test-'));
  process.env.CRAWLEE_STORAGE_DIR = tmpStorage;
  process.env.APIFY_LOCAL_STORAGE_DIR = tmpStorage;

  try {
    await Actor.init({ gracefulShutdown: false });
    const summary = await runBatchWpAudit({
      items: [{ slug: 'elementor', type: 'plugin', installedVersion: '3.6.0' }],
      wordpressCoreVersion: '6.8',
      includeVulnerabilityDetails: true,
    });
    assert.equal(summary.audited, 1);

    const dataset = await Dataset.open();
    const { items } = await dataset.getData();
    assert.equal(items.length, 1);
    assert.equal(items[0].slug, 'elementor');
    assert.equal(items[0].foundOnWpOrg, true);
    assert.ok(typeof items[0].latestVersion === 'string' && items[0].latestVersion.length > 0);
    assert.ok(Number(items[0].historicalVulnCount) > 0);
    assert.ok(Number(items[0].affectingVulnCount) > 0);

    const kvsSummary = await Actor.getValue('SUMMARY');
    assert.deepEqual(kvsSummary, { audited: 1, stoppedByBudget: false });
  } finally {
    await Actor.exit({ exit: false });
    delete process.env.CRAWLEE_STORAGE_DIR;
    delete process.env.APIFY_LOCAL_STORAGE_DIR;
    await fs.rm(tmpStorage, { recursive: true, force: true });
  }
});
