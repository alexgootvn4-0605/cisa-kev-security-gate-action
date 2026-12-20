# CISA KEV Security Gate Action

A **zero-dependency, Node 20+ GitHub Action** that checks CVEs, CycloneDX/SPDX SBOMs, lockfiles, and scanner reports against the live **CISA Known Exploited Vulnerabilities (KEV)** catalog in under 1 second—with no API keys, no containers, and full `$GITHUB_STEP_SUMMARY` Markdown reporting.

## Why Use This Action?

- **Zero dependencies & instant startup:** Pure Node 20 ESM (`fetch` + `node:fs`), no `npm install`, no Docker build delay.
- **No API keys or rate-limit walls:** Fetches the official CISA KEV JSON feed directly (with automatic fallback to CISA's official `cisagov/kev-data` GitHub mirror if an edge CDN blocks a runner IP).
- **Multi-format input:** Accepts comma/newline-separated `cves`, **CycloneDX / SPDX JSON SBOMs** (`sbom-path`), and **lockfiles / SARIF / vulnerability scan JSON** (`lockfile-path`).
- **Actionable PR summaries:** Writes a clean Markdown table with NVD links, vendor/product, ransomware campaign status, CISA remediation due dates, and required actions directly to `$GITHUB_STEP_SUMMARY`.
- **Flexible gating:** Configure `fail-on-kev`, `max-kev-count`, `ransomware-only`, and `ignore-cves`.

## Quick Start

```yaml
name: CISA KEV Security Gate

on:
  push:
    branches: [main]
  pull_request:

jobs:
  kev-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run CISA KEV Security Gate
        id: kev
        uses: alexgootvn4-0605/cisa-kev-security-gate-action@v1.0.0
        with:
          # Provide explicit CVEs, an SBOM JSON file, and/or scanner/lockfile reports
          cves: 'CVE-2024-3094,CVE-2021-44228'
          # sbom-path: 'sbom.cdx.json'
          # lockfile-path: 'trivy-results.json'
          fail-on-kev: 'true'
          max-kev-count: '0'
```

## Example: Gating a CycloneDX SBOM or Trivy / Grype Report

```yaml
      - name: Run CISA KEV Gate on SBOM
        uses: alexgootvn4-0605/cisa-kev-security-gate-action@v1.0.0
        with:
          sbom-path: './artifacts/bom.cdx.json'
          ignore-cves: 'CVE-2020-12345'
          ransomware-only: 'false'
          fail-on-kev: 'true'
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `cves` | `''` | Comma, space, or newline-separated CVE IDs to evaluate. |
| `sbom-path` | `''` | Path (or comma-separated paths) to CycloneDX or SPDX JSON SBOM file(s). |
| `lockfile-path` | `''` | Path (or comma-separated paths) to lockfiles, JSON manifests, SARIF, or scanner reports. |
| `ignore-cves` | `''` | Comma, space, or newline-separated CVE IDs to ignore during evaluation. |
| `fail-on-kev` | `'true'` | Exit non-zero (`1`) when matched KEV count exceeds `max-kev-count`. |
| `max-kev-count` | `'0'` | Maximum allowed KEV matches before failing. |
| `ransomware-only` | `'false'` | Only count/fail on KEV entries with `knownRansomwareCampaignUse == "Known"`. |
| `feed-url` | Official CISA KEV JSON | Custom CISA KEV JSON URL (defaults to CISA feed with `cisagov/kev-data` fallback). |
| `summary` | `'true'` | Append a Markdown table to `$GITHUB_STEP_SUMMARY`. |

## Outputs

| Output | Description |
| --- | --- |
| `matched-count` | Count of matched CISA KEV entries. |
| `matched-cves` | Comma-separated matched CVE IDs. |
| `ransomware-count` | Count of matched entries flagged for known ransomware campaign use. |
| `catalog-version` | CISA KEV `catalogVersion` (e.g. `2026.12.16`). |
| `catalog-count` | Total entries in the fetched CISA KEV catalog. |
| `passed` | `'true'` or `'false'`. |

## Run Locally

```bash
node --test
```

## Ecosystem & Security Intelligence Resources

- **Security Datasets, CI/CD Packs & Starter Kits:** [DevIntel Store on Payhip](https://payhip.com/DevIntelStore) · [GootVenture on Gumroad](https://gootventure.gumroad.com)
- **Hosted REST API (Free Basic Tier, RapidAPI):** [CISA KEV Vulnerability Catalog API](https://rapidapi.com/NguyenHuy-4D7dNhNGk/api/cisa-kev-vulnerability-catalog-api) — query live KEV CVEs over HTTPS from any language or CI runner
- **Automated CISA KEV & Threat APIs (MCP-ready):** [DevIntel Apify Actors](https://apify.com/thoughtful_jujube_nf1) (`cisa-kev-cve-intelligence` & 20+ proxy-free scrapers)
- **Custom DevSecOps / Threat Intel Automation:** `alexgootvn4@gmail.com`

## License

[MIT](./LICENSE)
