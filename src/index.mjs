import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const DEFAULT_CISA_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const FALLBACK_CISA_FEED_URL =
  'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';

const CVE_REGEX = /\bCVE-\d{4}-\d{4,}\b/gi;

export function parseBoolean(val, defaultValue = false) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultValue;
  return ['1', 'true', 'yes', 'on'].includes(String(val).trim().toLowerCase());
}

export function parseIntInput(val, defaultValue = 0) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultValue;
  const n = Number.parseInt(String(val).trim(), 10);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid non-negative integer input: ${val}`);
  }
  return n;
}

export function splitList(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function extractCvesFromText(text) {
  if (!text) return [];
  const matches = String(text).match(CVE_REGEX) || [];
  return [...new Set(matches.map((id) => id.toUpperCase()))];
}

function collectStrings(node, out) {
  if (node === null || node === undefined) return;
  if (typeof node === 'string') {
    for (const cve of extractCvesFromText(node)) out.add(cve);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectStrings(item, out);
    return;
  }
  if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      for (const cve of extractCvesFromText(k)) out.add(cve);
      collectStrings(v, out);
    }
  }
}

export function extractCvesFromContent(rawText) {
  const found = new Set(extractCvesFromText(rawText));
  const trimmed = String(rawText || '').trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      collectStrings(parsed, found);
    } catch {
      // Fallback regex extraction already ran above for non-JSON / partial content.
    }
  }
  return [...found];
}

export function collectInputCves({ cves = '', sbomPath = '', lockfilePath = '', ignoreCves = '', cwd = process.cwd() }) {
  const collected = new Set();
  const sources = [];

  for (const cve of extractCvesFromText(cves)) {
    collected.add(cve);
  }
  if (cves && String(cves).trim()) {
    sources.push('input:cves');
  }

  const readFilePaths = [...splitList(sbomPath), ...splitList(lockfilePath)];
  for (const relOrAbs of readFilePaths) {
    const resolved = path.isAbsolute(relOrAbs) ? relOrAbs : path.resolve(cwd, relOrAbs);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Input file not found: ${relOrAbs} (resolved: ${resolved})`);
    }
    const content = fs.readFileSync(resolved, 'utf8');
    const fileCves = extractCvesFromContent(content);
    for (const cve of fileCves) collected.add(cve);
    sources.push(relOrAbs);
  }

  const ignored = new Set(extractCvesFromText(ignoreCves));
  const candidateCves = [...collected].filter((cve) => !ignored.has(cve)).sort();

  return {
    candidateCves,
    ignoredCves: [...ignored].sort(),
    sources
  };
}

export async function fetchKevCatalog(feedUrl = DEFAULT_CISA_FEED_URL, fetchImpl = fetch, timeoutMs = 15000) {
  const urlsToTry =
    feedUrl === DEFAULT_CISA_FEED_URL ? [DEFAULT_CISA_FEED_URL, FALLBACK_CISA_FEED_URL] : [feedUrl];

  let lastError = null;
  for (const url of urlsToTry) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        headers: {
          Accept: 'application/json',
          'User-Agent': 'cisa-kev-security-gate-action/1.0'
        },
        signal: controller.signal
      });
      if (!res.ok) {
        lastError = new Error(`HTTP ${res.status} from ${url}`);
        continue;
      }
      const data = await res.json();
      if (!data || !Array.isArray(data.vulnerabilities)) {
        lastError = new Error(`Invalid CISA KEV schema from ${url}`);
        continue;
      }
      return {
        sourceUrl: url,
        catalogVersion: String(data.catalogVersion || 'unknown'),
        dateReleased: String(data.dateReleased || ''),
        totalCount: Number.isFinite(data.count) ? data.count : data.vulnerabilities.length,
        vulnerabilities: data.vulnerabilities
      };
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Failed to fetch CISA KEV catalog: ${lastError ? lastError.message : 'unknown error'}`);
}

export function matchCvesAgainstKev(candidateCves, vulnerabilities, { ransomwareOnly = false } = {}) {
  const kevMap = new Map();
  for (const entry of vulnerabilities) {
    if (entry && entry.cveID) {
      kevMap.set(String(entry.cveID).toUpperCase(), entry);
    }
  }

  const matches = [];
  for (const cve of candidateCves) {
    const hit = kevMap.get(String(cve).toUpperCase());
    if (!hit) continue;
    const isRansomware = String(hit.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
    if (ransomwareOnly && !isRansomware) continue;
    matches.push(hit);
  }

  matches.sort((a, b) => String(a.cveID).localeCompare(String(b.cveID)));
  return matches;
}

function escMd(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

export function buildMarkdownSummary({
  catalogVersion,
  totalCount,
  sourceUrl,
  candidateCves,
  matches,
  maxKevCount,
  passed,
  ransomwareOnly
}) {
  const ransomwareHits = matches.filter(
    (m) => String(m.knownRansomwareCampaignUse || '').toLowerCase() === 'known'
  ).length;

  const lines = [
    '## CISA KEV Security Gate',
    '',
    `- **Status:** ${passed ? 'PASS' : 'FAIL'}`,
    `- **CISA KEV Catalog:** \`${catalogVersion}\` (${totalCount} known exploited vulnerabilities, source: \`${sourceUrl}\`)`,
    `- **Evaluated CVEs:** ${candidateCves.length} | **KEV Matches:** ${matches.length} (Ransomware: ${ransomwareHits}) | **Max Allowed:** ${maxKevCount}${ransomwareOnly ? ' (ransomware-only mode)' : ''}`,
    ''
  ];

  if (matches.length === 0) {
    lines.push('No CISA Known Exploited Vulnerabilities matched in the evaluated inputs.');
  } else {
    lines.push('| CVE | Vendor / Product | Vulnerability | Ransomware | Due Date | Required Action |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const m of matches) {
      const cveLink = `[${escMd(m.cveID)}](https://nvd.nist.gov/vuln/detail/${encodeURIComponent(m.cveID)})`;
      const target = `${escMd(m.vendorProject)} / ${escMd(m.product)}`;
      lines.push(
        `| ${cveLink} | ${target} | ${escMd(m.vulnerabilityName)} | ${escMd(m.knownRansomwareCampaignUse || 'Unknown')} | ${escMd(m.dueDate || 'N/A')} | ${escMd(m.requiredAction || '')} |`
      );
    }
  }

  lines.push(
    '',
    '---',
    '_Powered by [CISA KEV Security Gate](https://github.com/alexgootvn4-0605/cisa-kev-security-gate-action) · Security datasets & CI packs: [DevIntel Store](https://payhip.com/DevIntelStore) · [Apify KEV Actor](https://apify.com/thoughtful_jujube_nf1/cisa-kev-cve-intelligence) · Consulting: alexgootvn4@gmail.com_'
  );

  return `${lines.join('\n')}\n`;
}

export function writeGitHubOutputs(outputs, outputFile = process.env.GITHUB_OUTPUT) {
  if (!outputFile) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${String(v ?? '').replace(/[\r\n]/g, ' ')}`);
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

export function writeStepSummary(markdown, summaryFile = process.env.GITHUB_STEP_SUMMARY) {
  if (!summaryFile) return;
  fs.appendFileSync(summaryFile, markdown, 'utf8');
}

export async function runGate(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;

  const cves = options.cves ?? env.INPUT_CVES ?? '';
  const sbomPath = options.sbomPath ?? env['INPUT_SBOM-PATH'] ?? '';
  const lockfilePath = options.lockfilePath ?? env['INPUT_LOCKFILE-PATH'] ?? '';
  const ignoreCves = options.ignoreCves ?? env['INPUT_IGNORE-CVES'] ?? '';
  const failOnKev = parseBoolean(options.failOnKev ?? env['INPUT_FAIL-ON-KEV'], true);
  const maxKevCount = parseIntInput(options.maxKevCount ?? env['INPUT_MAX-KEV-COUNT'], 0);
  const ransomwareOnly = parseBoolean(options.ransomwareOnly ?? env['INPUT_RANSOMWARE-ONLY'], false);
  const feedUrl = (options.feedUrl ?? env['INPUT_FEED-URL'] ?? '').trim() || DEFAULT_CISA_FEED_URL;
  const writeSummaryFlag = parseBoolean(options.summary ?? env.INPUT_SUMMARY, true);

  const { candidateCves, ignoredCves, sources } = collectInputCves({
    cves,
    sbomPath,
    lockfilePath,
    ignoreCves,
    cwd: options.cwd || process.cwd()
  });

  const catalog = await fetchKevCatalog(feedUrl, fetchImpl);
  const matches = matchCvesAgainstKev(candidateCves, catalog.vulnerabilities, { ransomwareOnly });
  const ransomwareCount = matches.filter(
    (m) => String(m.knownRansomwareCampaignUse || '').toLowerCase() === 'known'
  ).length;

  const exceeded = matches.length > maxKevCount;
  const passed = !(failOnKev && exceeded);

  const matchedCvesStr = matches.map((m) => m.cveID).join(',');
  const outputs = {
    'matched-count': String(matches.length),
    'matched-cves': matchedCvesStr,
    'ransomware-count': String(ransomwareCount),
    'catalog-version': catalog.catalogVersion,
    'catalog-count': String(catalog.totalCount),
    passed: String(passed)
  };

  writeGitHubOutputs(outputs, options.outputFile ?? env.GITHUB_OUTPUT);

  const markdown = buildMarkdownSummary({
    catalogVersion: catalog.catalogVersion,
    totalCount: catalog.totalCount,
    sourceUrl: catalog.sourceUrl,
    candidateCves,
    matches,
    maxKevCount,
    passed,
    ransomwareOnly
  });

  if (writeSummaryFlag) {
    writeStepSummary(markdown, options.summaryFile ?? env.GITHUB_STEP_SUMMARY);
  }

  return {
    passed,
    exceeded,
    failOnKev,
    candidateCves,
    ignoredCves,
    sources,
    matches,
    outputs,
    markdown,
    catalog
  };
}

async function main() {
  try {
    const result = await runGate();
    console.log(
      `CISA KEV Gate: catalog=${result.catalog.catalogVersion} (${result.catalog.totalCount} entries), evaluated=${result.candidateCves.length} CVEs, matched=${result.matches.length}, passed=${result.passed}`
    );
    if (result.matches.length > 0) {
      console.log(`Matched KEV CVEs: ${result.outputs['matched-cves']}`);
    }
    if (!result.passed) {
      console.error(
        `::error::CISA KEV Security Gate failed: ${result.matches.length} matched KEV(s) exceeded threshold (${result.outputs['matched-cves']}).`
      );
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`::error::${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}

const isCliEntry =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isCliEntry) {
  await main();
}
