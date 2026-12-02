import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { auditWpComponent, type WpSupplyChainAuditReport } from './riskEngine.js';

export interface WpMcpFactoryOptions {
  onBillableUnit?: (count: number) => Promise<{ chargedCount: number; reason?: string }>;
}

/**
 * Creates the native MCP Server exposed by the Apify Standby Server Actor at /mcp.
 */
export function createWpSupplyChainMcpServer(options: WpMcpFactoryOptions = {}): McpServer {
  const server = new McpServer({
    name: 'caliberfoundry-wp-supply-chain-risk-gate',
    version: '1.0.0',
  });

  server.registerTool(
    'audit_wp_component',
    {
      title: 'Audit Single WordPress Plugin or Theme Supply-Chain Risk',
      description:
        'Use to security-audit a WordPress plugin or theme by slug. Cross-joins WordPress.org metadata, WPVulnerability CVE/CVSS/KEV/EPSS feeds, and optional OSV.dev advisories into a 0-100 risk score, PASS/MONITOR/ACT_NOW/BLOCK gate, and safeUpgradeVersion.',
      inputSchema: {
        slug: z.string().min(1).max(128).describe('WordPress.org plugin or theme slug (e.g. elementor).'),
        type: z.enum(['plugin', 'theme']).optional().default('plugin').describe('Component type.'),
        installedVersion: z.string().optional().describe('Currently installed version to evaluate exact CVE exposure.'),
        composerPackage: z.string().optional().describe('Optional Packagist vendor/package name for OSV.dev check.'),
        wordpressCoreVersion: z.string().optional().default('6.8').describe('Target WordPress core version.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      if (options.onBillableUnit) {
        const charge = await options.onBillableUnit(1);
        if (charge.chargedCount < 1) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', message: charge.reason }) }],
          };
        }
      }
      const report = await auditWpComponent(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      };
    }
  );

  server.registerTool(
    'audit_wp_stack',
    {
      title: 'Audit Full WordPress Plugin & Theme Stack',
      description:
        'Use to scan an entire WordPress plugin and theme inventory (up to 50 items) in a single MCP request, sorting highest-risk vulnerable dependencies first with an overall deployment gate.',
      inputSchema: {
        components: z
          .array(
            z.object({
              slug: z.string().min(1).max(128),
              type: z.enum(['plugin', 'theme']).optional().default('plugin'),
              installedVersion: z.string().optional(),
              composerPackage: z.string().optional(),
            })
          )
          .min(1)
          .max(50),
        wordpressCoreVersion: z.string().optional().default('6.8'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ components, wordpressCoreVersion }) => {
      let permitted = components.length;
      if (options.onBillableUnit) {
        const charge = await options.onBillableUnit(components.length);
        permitted = charge.chargedCount;
        if (permitted < 1) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', message: charge.reason }) }],
          };
        }
      }

      const slice = components.slice(0, permitted);
      const reports: WpSupplyChainAuditReport[] = await Promise.all(
        slice.map((item) =>
          auditWpComponent({
            ...item,
            wordpressCoreVersion,
            includeVulnerabilityDetails: true,
          })
        )
      );

      reports.sort((a, b) => b.riskScore - a.riskScore);
      const overallGate = reports.some((r) => r.gateDecision === 'BLOCK')
        ? 'BLOCK'
        : reports.some((r) => r.gateDecision === 'ACT_NOW')
          ? 'ACT_NOW'
          : reports.some((r) => r.gateDecision === 'MONITOR')
            ? 'MONITOR'
            : 'PASS';

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                overallGate,
                auditedCount: reports.length,
                requestedCount: components.length,
                truncatedByBudget: reports.length < components.length,
                reports,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  return server;
}
