import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { Actor, log } from 'apify';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { auditWpComponent, type WpAuditInputItem } from './riskEngine.js';
import { createWpSupplyChainMcpServer } from './mcpServer.js';

const DetailedItemSchema = z.object({
  slug: z.string().min(1).max(128),
  type: z.enum(['plugin', 'theme']).optional().default('plugin'),
  installedVersion: z.string().optional(),
  composerPackage: z.string().optional(),
});

const ActorInputSchema = z
  .object({
    pluginSlugs: z.array(z.string().min(1).max(128)).optional().default([]),
    items: z.array(DetailedItemSchema).optional().default([]),
    wordpressCoreVersion: z.string().optional().default('6.8'),
    includeVulnerabilityDetails: z.boolean().optional().default(true),
    timeoutMs: z.number().int().min(1000).max(30000).optional().default(10000),
  })
  .refine((val) => val.pluginSlugs.length > 0 || val.items.length > 0, {
    message: 'Provide at least one slug in pluginSlugs or items.',
  });

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > 1024 * 1024) {
      throw new Error('Request body exceeds 1MB limit');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? JSON.parse(text) : undefined;
}

/**
 * Starts the Apify Standby Server Actor HTTP listener at /mcp with multi-tenant PPE billing.
 */
export async function startStandbyWpMcpServer(options?: {
  port?: number;
  chargeFn?: (count: number, requestId?: string) => Promise<{ chargedCount: number; reason?: string }>;
}): Promise<{ httpServer: http.Server; port: number; close: () => Promise<void> }> {
  const envPort = Number(process.env.PORT || process.env.ACTOR_WEB_SERVER_PORT || 0) || undefined;
  const targetPort = options?.port ?? envPort ?? (Actor.config.get('standbyPort') || 8080);

  const chargeFn =
    options?.chargeFn ??
    (async (count: number, requestId?: string) => {
      const pricingInfo = Actor.getChargingManager().getPricingInfo();
      if (!pricingInfo.isPayPerEvent) {
        return { chargedCount: count };
      }
      const idempotencyKey = requestId ? `req-${requestId}-${crypto.randomUUID()}` : crypto.randomUUID();
      const result = await Actor.charge({
        eventName: 'wp-component-audited',
        count,
        requestId,
        idempotencyKey,
      });
      return {
        chargedCount: result.chargedCount,
        reason: result.chargedCount < 1 ? 'Pay-per-event budget limit reached.' : undefined,
      };
    });

  const httpServer = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    if (req.headers['x-apify-container-server-readiness-probe']) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Readiness probe OK\n');
      return;
    }

    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    if (reqUrl.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', mode: 'standby-mcp' }));
      return;
    }

    if (reqUrl.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found', expectedMcpPath: '/mcp' }));
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'method_not_allowed', message: 'Standby /mcp expects POST JSON-RPC.' }));
      return;
    }

    const requestIdHeader = req.headers['x-actor-request-id'] ?? req.headers['x-apify-request-id'];
    const apifyRequestId = Array.isArray(requestIdHeader) ? requestIdHeader[0] : requestIdHeader;

    try {
      const parsedBody = await readJsonBody(req);
      const server = createWpSupplyChainMcpServer({
        onBillableUnit: (count) => chargeFn(count, apifyRequestId),
      });
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (err) {
      log.error('Standby WP MCP request failed', { error: err instanceof Error ? err.message : String(err) });
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'internal_error' }));
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(targetPort, () => {
      httpServer.removeListener('error', reject);
      resolve();
    });
  });

  const address = httpServer.address();
  const boundPort = typeof address === 'object' && address ? address.port : targetPort;
  return {
    httpServer,
    port: boundPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/**
 * Runs standard Apify batch execution: normalizes pluginSlugs + items, charges 1 PPE event per unit, and pushes Dataset rows.
 */
export async function runBatchWpAudit(rawInput: unknown): Promise<{ audited: number; stoppedByBudget: boolean }> {
  const inputObj = rawInput && typeof rawInput === 'object' ? (rawInput as Record<string, unknown>) : {};
  const hasSlugs = Array.isArray(inputObj.pluginSlugs) && inputObj.pluginSlugs.length > 0;
  const hasItems = Array.isArray(inputObj.items) && inputObj.items.length > 0;
  const normalizedInput =
    hasSlugs || hasItems
      ? inputObj
      : {
          ...inputObj,
          pluginSlugs: ['elementor', 'contact-form-7'],
        };
  const parsed = ActorInputSchema.parse(normalizedInput);

  const queue: WpAuditInputItem[] = [];
  const seen = new Set<string>();

  for (const item of parsed.items) {
    const key = `${item.type}:${item.slug.trim().toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    queue.push({
      ...item,
      wordpressCoreVersion: parsed.wordpressCoreVersion,
      includeVulnerabilityDetails: parsed.includeVulnerabilityDetails,
      timeoutMs: parsed.timeoutMs,
    });
  }

  for (const slug of parsed.pluginSlugs) {
    const key = `plugin:${slug.trim().toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    queue.push({
      slug,
      type: 'plugin',
      wordpressCoreVersion: parsed.wordpressCoreVersion,
      includeVulnerabilityDetails: parsed.includeVulnerabilityDetails,
      timeoutMs: parsed.timeoutMs,
    });
  }

  const isPayPerEvent = Actor.getChargingManager().getPricingInfo().isPayPerEvent;
  let audited = 0;
  let stoppedByBudget = false;

  for (const item of queue) {
    let eventChargeLimitReached = false;
    if (isPayPerEvent) {
      const chargeResult = await Actor.charge({
        eventName: 'wp-component-audited',
        count: 1,
        idempotencyKey: `wp-${item.type ?? 'plugin'}-${item.slug}-${audited}`,
      });
      if (chargeResult.chargedCount < 1) {
        log.warning('Budget limit reached; halting remaining WP audits cleanly.', { audited });
        stoppedByBudget = true;
        break;
      }
      eventChargeLimitReached = chargeResult.eventChargeLimitReached;
    }

    const report = await auditWpComponent(item);
    await Actor.pushData(report);
    audited += 1;

    if (eventChargeLimitReached) {
      stoppedByBudget = audited < queue.length;
      break;
    }
  }

  await Actor.setValue('SUMMARY', { audited, stoppedByBudget });
  return { audited, stoppedByBudget };
}

/**
 * Starts the local stdio MCP transport (default for Glama, Claude Desktop, Cursor, and self-hosted CLI).
 */
export async function startStdioMcpServer(options?: { allowPrivateHosts?: boolean }): Promise<void> {
  const server = createWpSupplyChainMcpServer();
  const transport = new StdioServerTransport();
  const shutdown = async () => {
    try { await transport.close(); } catch {}
    try { await server.close(); } catch {}
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
  await server.connect(transport);
}

async function main(): Promise<void> {
  const isExplicitStdio = process.argv.includes('--stdio') || process.env.MCP_TRANSPORT === 'stdio';
  const isExplicitHttp =
    process.argv.includes('--http') ||
    process.env.APIFY_META_ORIGIN === 'STANDBY' ||
    process.env.MCP_STANDBY_MODE === 'true' ||
    process.env.MCP_TRANSPORT === 'http';
  const isApifyBatch =
    process.argv.includes('--batch') ||
    process.env.APIFY_IS_AT_HOME === '1' ||
    Boolean(process.env.APIFY_ACTOR_RUN_ID);

  const useStdio = isExplicitStdio || (!isExplicitHttp && !isApifyBatch);
  if (useStdio) {
    await startStdioMcpServer();
    return;
  }

  const inApifyCloud = process.env.APIFY_IS_AT_HOME === '1' || process.env.APIFY_META_ORIGIN === 'STANDBY';
  if (inApifyCloud || isApifyBatch) {
    await Actor.init();
  }

  if (isExplicitHttp) {
    const standby = await startStandbyWpMcpServer();
    log.info('Standby Streamable HTTP MCP server listening', { port: standby.port, path: '/mcp' });
    const shutdown = async () => {
      await standby.close();
      if (inApifyCloud) await Actor.exit();
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
    return;
  }

  try {
    const rawInput = await Actor.getInput();
    const summary = await runBatchWpAudit(rawInput ?? {});
    log.info('Batch run finished', summary);
  } finally {
    await Actor.exit();
  }
}

const isEntrypoint = Boolean(
  process.argv[1] && (process.argv[1].endsWith('main.js') || process.argv[1].endsWith('main.ts'))
);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
