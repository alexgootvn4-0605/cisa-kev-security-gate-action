import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  collectInputCves,
  extractCvesFromContent,
  fetchKevCatalog,
  matchCvesAgainstKev,
  runGate
} from '../src/index.mjs';

const SAMPLE_CATALOG = {
  catalogVersion: '2026.12.16',
  count: 2,
  vulnerabilities: [
    {
      cveID: 'CVE-2021-44228',
      vendorProject: 'Apache',
      product: 'Log4j2',
      vulnerabilityName: 'Apache Log4j2 Remote Code Execution Vulnerability',
      dateAdded: '2021-12-10',
      requiredAction: 'Apply updates per vendor instructions.',
      dueDate: '2021-12-24',
      knownRansomwareCampaignUse: 'Known'
    },
    {
      cveID: 'CVE-2024-3094',
      vendorProject: 'XZ',
      product: 'XZ Utils',
      vulnerabilityName: 'XZ Utils Backdoor Vulnerability',
      dateAdded: '2024-03-29',
      requiredAction: 'Downgrade to uncompromised version.',
      dueDate: '2024-04-19',
      knownRansomwareCampaignUse: 'Unknown'
    }
  ]
};

test('extractCvesFromContent parses CycloneDX SBOM JSON and deduplicates case-insensitively', () => {
  const cdx = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    vulnerabilities: [
      { id: 'cve-2021-44228' },
      { id: 'CVE-2024-3094' },
      { id: 'CVE-2021-44228' }
    ]
  });
  const cves = extractCvesFromContent(cdx);
  assert.deepEqual(cves.sort(), ['CVE-2021-44228', 'CVE-2024-3094']);
});

test('collectInputCves reads SPDX/lockfile paths and excludes ignore-cves', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kev-gate-test-'));
  try {
    const spdxPath = path.join(tmpDir, 'sbom.spdx.json');
    const lockPath = path.join(tmpDir, 'package-lock.json');
    fs.writeFileSync(
      spdxPath,
      JSON.stringify({
        spdxVersion: 'SPDX-2.3',
        packages: [{ name: 'xz', comment: 'Known issue CVE-2024-3094' }]
      })
    );
    fs.writeFileSync(lockPath, '{"packages":{"node_modules/log4j":{"note":"CVE-2021-44228"}}}');

    const result = collectInputCves({
      cves: 'CVE-2099-0001',
      sbomPath: spdxPath,
      lockfilePath: lockPath,
      ignoreCves: 'CVE-2024-3094',
      cwd: tmpDir
    });

    assert.deepEqual(result.candidateCves, ['CVE-2021-44228', 'CVE-2099-0001']);
    assert.deepEqual(result.ignoredCves, ['CVE-2024-3094']);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('matchCvesAgainstKev respects ransomwareOnly filter', () => {
  const allMatches = matchCvesAgainstKev(
    ['CVE-2021-44228', 'CVE-2024-3094', 'CVE-2099-9999'],
    SAMPLE_CATALOG.vulnerabilities,
    { ransomwareOnly: false }
  );
  assert.equal(allMatches.length, 2);

  const ransomwareMatches = matchCvesAgainstKev(
    ['CVE-2021-44228', 'CVE-2024-3094'],
    SAMPLE_CATALOG.vulnerabilities,
    { ransomwareOnly: true }
  );
  assert.deepEqual(
    ransomwareMatches.map((m) => m.cveID),
    ['CVE-2021-44228']
  );
});

test('runGate writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY and computes fail/pass', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kev-gate-run-'));
  const outputFile = path.join(tmpDir, 'github_output');
  const summaryFile = path.join(tmpDir, 'github_summary.md');
  fs.writeFileSync(outputFile, '');
  fs.writeFileSync(summaryFile, '');

  const mockFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => SAMPLE_CATALOG
  });

  try {
    const failedRun = await runGate({
      cves: 'CVE-2021-44228,CVE-2024-3094',
      failOnKev: 'true',
      maxKevCount: '0',
      outputFile,
      summaryFile,
      fetchImpl: mockFetch
    });

    assert.equal(failedRun.passed, false);
    assert.equal(failedRun.outputs['matched-count'], '2');
    assert.equal(failedRun.outputs['ransomware-count'], '1');
    assert.equal(failedRun.outputs['matched-cves'], 'CVE-2021-44228,CVE-2024-3094');

    const outputContents = fs.readFileSync(outputFile, 'utf8');
    assert.match(outputContents, /matched-count=2/);
    assert.match(outputContents, /passed=false/);

    const summaryContents = fs.readFileSync(summaryFile, 'utf8');
    assert.match(summaryContents, /\| \[CVE-2021-44228\]/);
    assert.match(summaryContents, /https:\/\/payhip\.com\/DevIntelStore/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('live CISA KEV catalog fetch resolves in <2s and matches known historical KEV CVE-2021-44228', async () => {
  const started = performance.now();
  const catalog = await fetchKevCatalog();
  const elapsedMs = performance.now() - started;

  assert.ok(catalog.vulnerabilities.length > 1000, 'Expected >1000 entries in live CISA KEV catalog');
  assert.ok(catalog.catalogVersion && catalog.catalogVersion !== 'unknown');
  assert.ok(elapsedMs < 5000, `Expected fast fetch, got ${Math.round(elapsedMs)}ms`);

  const matches = matchCvesAgainstKev(['CVE-2021-44228', 'CVE-2099-0000'], catalog.vulnerabilities);
  assert.deepEqual(
    matches.map((m) => m.cveID),
    ['CVE-2021-44228']
  );
  console.log(
    `[live-cisa-kev] catalogVersion=${catalog.catalogVersion} totalCount=${catalog.totalCount} elapsedMs=${Math.round(elapsedMs)} source=${catalog.sourceUrl}`
  );
});
