import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { MAX_FILE_BYTES } from '../src/scanning/scan-constants.mjs';
import {
  ScanReportWriter,
  formatTextReport,
  saveLargeFilesLog,
} from '../src/reporting/scan-report-writer.mjs';

test('writes a dated manual-fix log for oversized files', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'gitsentinel-large-files-'));
  const report = {
    startedAt: '2026-11-13T06:29:14.561Z',
    mode: 'fix-public',
    findings: [
      {
        repo: 'owner/repo',
        branch: 'main',
        path: 'src/large.ts',
        kind: 'file-too-large',
        detail: `not scanned: exceeds ${MAX_FILE_BYTES} bytes`,
      },
      {
        repo: 'owner/repo',
        branch: 'main',
        path: 'src/other.ts',
        kind: 'manual-review',
        detail: 'review required',
      },
    ],
  };

  try {
    const logPath = saveLargeFilesLog(report, path.join(directory, 'scan-logs'));
    assert.equal(
      logPath,
      path.join(directory, 'scan-logs', 'large-files', '2026-11-13T06-29-14-561Z.txt'),
    );
    const log = readFileSync(logPath, 'utf8');
    assert.match(log, /Mode: fix-public/);
    assert.ok(log.includes(
      `owner/repo@main: src/large.ts (not scanned: exceeds ${MAX_FILE_BYTES} bytes)`,
    ));
    assert.ok(!log.includes('src/other.ts'));
    assert.equal(saveLargeFilesLog({ ...report, findings: [] }, path.join(directory, 'empty')), null);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('formats resumable scan status, errors, and applied fixes', () => {
  const report = formatTextReport({
    startedAt: '2026-11-12T00:00:00.000Z',
    finishedAt: '2026-11-12T00:01:00.000Z',
    mode: 'fix',
    repos: 1,
    branches: 1,
    skipped: 0,
    resumed: 1,
    incomplete: true,
    resumable: true,
    resumptionLogPath: 'scan-logs/resumptions/fix.jsonl',
    incompleteReasons: ['rate limit budget exhausted'],
    resolvedHigh: 1,
    unresolvedHigh: 0,
    findings: [],
    errors: [{
      phase: 'repository discovery',
      message: 'rate limit budget exhausted',
      logPath: 'scan-logs/errors/2026-11-12T00-00-00-000Z.txt',
    }],
    actions: [{
      repo: 'owner/repo',
      branch: 'main',
      result: 'fixed in place',
      fixedPaths: ['init', 'package.json'],
      deletedPaths: ['init'],
    }],
  });

  assert.match(report, /High findings fixed: 1/);
  assert.match(report, /High findings unresolved: 0/);
  assert.match(report, /Branches resumed: 1/);
  assert.match(report, /Resumption checkpoint: scan-logs\/resumptions\/fix\.jsonl/);
  assert.match(report, /rate limit budget exhausted/);
  assert.match(report, /Error logs: scan-logs\/errors\//);
  assert.match(report, /changed: package\.json; deleted: init/);
});

test('saves oversized file paths in the dated large-files log and report', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'gitsentinel-saved-large-files-'));
  const logRoot = path.join(directory, 'scan-logs');
  const jsonPath = path.join(directory, 'report.json');
  const report = {
    startedAt: '2026-11-13T07:15:00.000Z',
    mode: 'fix',
    findings: [{
      repo: 'owner/repo',
      branch: 'main',
      path: 'assets/archive.bin',
      kind: 'file-too-large',
      severity: 'medium',
      detail: `not scanned: exceeds ${MAX_FILE_BYTES} bytes`,
    }],
    actions: [],
  };
  const writer = new ScanReportWriter({
    logRoot,
    jsonPath,
    stepSummaryPath: null,
    logger: { log() {} },
  });

  try {
    writer.saveReport(report);

    assert.equal(
      report.largeFilesLogPath,
      path.join(logRoot, 'large-files', '2026-11-13T07-15-00-000Z.txt'),
    );
    assert.ok(readFileSync(report.largeFilesLogPath, 'utf8').includes('owner/repo@main: assets/archive.bin'));
    assert.equal(JSON.parse(readFileSync(jsonPath, 'utf8')).largeFilesLogPath, report.largeFilesLogPath);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
