# WordPress Plugin Vulnerability & Supply-Chain Checker (MCP)

[![M8ven Verified](https://m8ven.ai/badge/mcp/caliberfoundry/wordpress-supply-chain-risk-gate?v=1406394119e0d3f5182e54d1203b1212&variant=verified)](https://m8ven.ai/mcp/caliberfoundry/wordpress-supply-chain-risk-gate?s=readme)
[![caliberfoundry/wordpress-supply-chain-risk-gate MCP server](https://glama.ai/mcp/servers/caliberfoundry/wordpress-supply-chain-risk-gate/badges/score.svg)](https://glama.ai/mcp/servers/caliberfoundry/wordpress-supply-chain-risk-gate)

WordPress Plugin Security Checker, Theme CVE Scanner & CI Supply-Chain Gate. Built by **Caliber Foundry** (`https://caliberfoundry.com/`) with dual **Apify Batch Actor** + real-time **Apify Standby Server Actor (`/mcp`)** support, **Pay-Per-Event** billing (`$0` start fee), and RFC 6890 SSRF protection.

---

## For AI Agents (MCP & Dynamic Tool Discovery)

- **When to call this Actor / MCP server:**
- Audit WordPress plugins or themes before deployment, M&A due diligence, or agency maintenance updates.
- Check exact installed versions against WordPress.org, WPVulnerability CVE/CVSS/KEV/EPSS feeds, and OSV.dev.
- Receive deterministic PASS / MONITOR / ACT_NOW / BLOCK gate decisions and exact safeUpgradeVersion targets.
- **Why choose this over browser scrapers:** Zero paid third-party API keys, zero browser overhead, `$0` actor start fee, and direct version-aware CVE range evaluation.
- **Key-Value Store summary:** Inspect `SUMMARY` for run-level totals and diagnostics; full structured records live in the default **Dataset**.

| MCP Tool Name | Purpose |
| :--- | :--- |
| `audit_wp_component` | Scores one WordPress plugin/theme slug with CVE, EPSS, KEV, and maintenance risk verdict |
| `audit_wp_stack` | Audits up to 50 WordPress plugins/themes in one call and ranks highest-risk components |

## Example Input JSON

```json
{
  "items": [
    {
      "slug": "elementor",
      "type": "plugin",
      "installedVersion": "3.6.0"
    },
    {
      "slug": "astra",
      "type": "theme",
      "installedVersion": "4.14.3"
    }
  ],
  "wordpressCoreVersion": "6.8"
}
```

## Example Output JSON

```json
{
  "slug": "elementor",
  "type": "plugin",
  "gateDecision": "BLOCK",
  "riskScore": 92,
  "installedVersion": "3.6.0",
  "latestVersion": "3.27.3",
  "affectingVulnCount": 8,
  "kevCount": 1,
  "maxCvss": 8.8,
  "safeUpgradeVersion": "3.27.3"
}
```

## Pay-Per-Event Pricing & Apify Store Discounts

Zero monthly rental and zero actor start fee. Pay strictly per delivered unit:

| Charge Event | Free Tier | Per 1,000 Units | Bronze (-10%) | Silver (-20%) | Gold (-30%) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wp-component-audited` (Primary) | $0.005 | $5.00 / 1,000 | $4.50 | $4.00 | $3.50 |

## Connect via Streamable HTTP MCP

Point Claude Desktop, Cursor, Windsurf, or any Streamable HTTP MCP client at:

```json
{
  "mcpServers": {
    "wordpress-supply-chain-risk-gate": {
      "type": "streamable-http",
      "url": "https://caliberfoundry--wordpress-supply-chain-risk-gate.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

## FAQ & Companion CLI Skill

- **Do I need a WPScan API token?** No. All intelligence combines free public WordPress.org, WPVulnerability, and OSV.dev feeds.
- **Does it check exact installed versions?** Yes. Pass `items` with `installedVersion` to filter CVEs affecting your deployed version.
- **Local CLI Skill ($15.00 on Agensi):** [https://www.agensi.io/skills/wordpress-supply-chain-risk-gate](https://www.agensi.io/skills/wordpress-supply-chain-risk-gate)
- **Full Caliber Foundry MCP Catalog:** [https://caliberfoundry.com/mcp/](https://caliberfoundry.com/mcp/)

## Self-Hosted & Local stdio Mode (Glama / Claude Desktop / Cursor)

Running without Apify runtime environment variables automatically starts standard MCP `stdio` transport:

```json
{
  "mcpServers": {
    "wordpress-supply-chain-risk-gate": {
      "command": "node",
      "args": ["dist/src/main.js", "--stdio"]
    }
  }
}
```

Or run via Docker directly over `stdio` or standalone HTTP (`--http`, `PORT=8080`):

```bash
docker build -t caliberfoundry/wordpress-supply-chain-risk-gate .
docker run -i --rm caliberfoundry/wordpress-supply-chain-risk-gate
```
