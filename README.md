# WordPress Plugin & Theme Supply-Chain Risk Gate

[![M8ven Verified](https://m8ven.ai/badge/mcp/caliberfoundry/wordpress-supply-chain-risk-gate?v=1406394119e0d3f5182e54d1203b1212&variant=verified)](https://m8ven.ai/mcp/caliberfoundry/wordpress-supply-chain-risk-gate?s=readme)

Zero-API-key supply-chain intelligence and security gate for **WordPress agencies, hosting platforms, M&A due diligence teams, and AI coding agents**.

Built by **Caliber Foundry** (`https://caliberfoundry.com/`). Works both as a scheduled **Apify Batch Actor** and as a real-time **Apify Server Actor (`/mcp`)** via `https://mcp.apify.com`.

## Why This Actor

Unlike legacy WordPress scanners tied to paid or sunset API keys, this Actor cross-joins three free, official public data sources in parallel with zero browser overhead:
1. **WordPress.org Plugin & Theme Directory API (`1.2`)** — active installs, update recency (`daysSinceUpdate`), `tested` WordPress core drift, support thread resolution rate, and single-maintainer bus factor.
2. **WPVulnerability Public JSON Feed (`wpvulnerability.net`)** — live CVE IDs, CVSS v3 scores, EPSS exploit probabilities, CISA KEV flags, closed-plugin notices, and exact affected version ranges.
3. **OSV.dev Packagist API (`api.osv.dev`)** — optional cross-check when `composerPackage` is supplied.

Outputs a deterministic **`0–100` risk score**, actionable gate decision (**`PASS` / `MONITOR` / `ACT_NOW` / `BLOCK`**), and exact **`safeUpgradeVersion`**.

## Example Input JSON

```json
{
  "items": [
    { "slug": "elementor", "type": "plugin", "installedVersion": "3.6.0" },
    { "slug": "astra", "type": "theme", "installedVersion": "4.14.3" }
  ],
  "wordpressCoreVersion": "6.8",
  "includeVulnerabilityDetails": true
}
```

## Example Output JSON

```json
{
  "slug": "elementor",
  "type": "plugin",
  "gateDecision": "ACT_NOW",
  "riskScore": 60,
  "installedVersion": "3.6.0",
  "latestVersion": "4.4.2",
  "isOutdated": true,
  "safeUpgradeVersion": "4.4.2",
  "affectingVulnCount": 12,
  "unfixedVulnCount": 0,
  "kevCount": 0,
  "maxCvss": 7.1,
  "daysSinceUpdate": 4,
  "activeInstalls": 10000000
}
```

## Connect via Apify MCP (`mcp.apify.com`)

```json
{
  "mcpServers": {
    "wp-supply-chain-gate": {
      "url": "https://mcp.apify.com/?tools=caliberfoundry/wordpress-supply-chain-risk-gate"
    }
  }
}
```

## Pricing (Pay-Per-Event)

- **`wp-component-audited`:** `$0.005` per audited plugin or theme (`$5.00 / 1,000` checks, zero Actor start fee).

## FAQ

- **Does this scan or attack live WordPress sites?** No. It queries only official directory and public vulnerability feeds by plugin/theme slug and installed version.
- **Are any third-party API keys required?** No. All three intelligence feeds operate cleanly without user API keys.
