import fs from 'node:fs';
import path from 'node:path';

function actionPathDetails(action) {
  const deletedPaths = new Set(action.deletedPaths ?? []);
  const changedPaths = (action.fixedPaths ?? []).filter((filePath) => !deletedPaths.has(filePath));
  return [
    changedPaths.length ? `changed: ${changedPaths.join(', ')}` : '',
    deletedPaths.size ? `deleted: ${[...deletedPaths].join(', ')}` : '',
  ].filter(Boolean).join('; ');
}

export function formatTextReport(report) {
  const lines = [
    'GitSentinel scan report',
    `Started (UTC): ${report.startedAt}`,
    `Finished (UTC): ${report.finishedAt}`,
    `Mode: ${report.mode}`,
    `Repositories scanned: ${report.repos}`,
    `Branches scanned: ${report.branches}`,
    `Branches resumed: ${report.resumed ?? 0}`,
    `Unchanged branches skipped: ${report.skipped}`,
    `Scan incomplete: ${report.incomplete ? 'yes' : 'no'}`,
    ...(report.resumable ? [`Resumption checkpoint: ${report.resumptionLogPath}`] : []),
    `High findings fixed: ${report.resolvedHigh ?? 0}`,
    `High findings unresolved: ${report.unresolvedHigh ?? 0}`,
    ...(report.incompleteReasons?.length
      ? ['Incomplete reasons:', ...report.incompleteReasons.map((reason) => `- ${reason}`)]
      : []),
    ...(report.errors?.length ? [`Error logs: ${report.errors.map((error) => error.logPath).join(', ')}`] : []),
    ...(report.errors?.length
      ? ['Errors:', ...report.errors.map((error) => `- ${error.phase}: ${error.message} (details: ${error.logPath})`)]
      : []),
    ...(report.largeFilesLogPath ? [`Oversized files for manual fixing: ${report.largeFilesLogPath}`] : []),
    '',
    `Findings (${report.findings.length}):`,
  ];

  if (report.findings.length) {
    for (const finding of report.findings) {
      lines.push(`- [${finding.severity.toUpperCase()}] ${finding.repo}@${finding.branch}: ${finding.path}`);
      lines.push(`  Kind: ${finding.kind}`);
      lines.push(`  Details: ${finding.detail}`);
    }
  } else {
    lines.push('- None');
  }

  lines.push('', 'Fixes and other actions:');
  if (report.actions.length) {
    for (const action of report.actions) {
      const pathDetails = actionPathDetails(action);
      lines.push(`- ${action.repo}@${action.branch}: ${action.result}${pathDetails ? ` (${pathDetails})` : ''}`);
    }
  } else {
    lines.push('- No fixes or other actions were performed');
  }
  return `${lines.join('\n')}\n`;
}

export function saveLargeFilesLog(report, logRoot = 'scan-logs') {
  const findings = report.findings.filter((finding) => finding.kind === 'file-too-large');
  if (!findings.length) return null;

  const directory = path.join(logRoot, 'large-files');
  fs.mkdirSync(directory, { recursive: true });
  const timestamp = report.startedAt.replace(/[:.]/g, '-');
  const logPath = path.join(directory, `${timestamp}.txt`);
  const lines = [
    'GitSentinel files too large to scan (manual fixing required)',
    `Started (UTC): ${report.startedAt}`,
    `Mode: ${report.mode}`,
    '',
    ...findings.map((finding) => `- ${finding.repo}@${finding.branch}: ${finding.path} (${finding.detail})`),
    '',
  ];
  fs.writeFileSync(logPath, lines.join('\n'));
  return logPath;
}

export function saveErrorLog(error, phase, logRoot = 'scan-logs') {
  const directory = path.join(logRoot, 'errors');
  fs.mkdirSync(directory, { recursive: true });
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const logPath = path.join(directory, `${timestamp}.txt`);
  const name = error instanceof Error ? error.name : 'NonErrorThrown';
  const message = error instanceof Error ? error.message : String(error);
  const stack = error instanceof Error && error.stack ? error.stack : 'No stack trace available';
  fs.writeFileSync(logPath, [
    `Timestamp (UTC): ${new Date().toISOString()}`,
    `Phase: ${phase}`,
    `Error: ${name}`,
    `Message: ${message}`,
    '',
    'Stack:',
    stack,
    '',
  ].join('\n'));
  return logPath;
}

/** Writes machine-readable reports, operator logs, and the Actions summary. */
export class ScanReportWriter {
  constructor({
    logRoot = 'scan-logs',
    jsonPath = 'report.json',
    stepSummaryPath = process.env.GITHUB_STEP_SUMMARY,
    logger = console,
  } = {}) {
    this.logRoot = logRoot;
    this.jsonPath = jsonPath;
    this.stepSummaryPath = stepSummaryPath;
    this.logger = logger;
  }

  saveError(error, phase) {
    return saveErrorLog(error, phase, this.logRoot);
  }

  saveReport(report) {
    report.largeFilesLogPath = saveLargeFilesLog(report, this.logRoot) ?? undefined;
    fs.writeFileSync(this.jsonPath, JSON.stringify(report, null, 2));
    fs.mkdirSync(this.logRoot, { recursive: true });
    const timestamp = report.startedAt.replace(/[:.]/g, '-');
    fs.writeFileSync(path.join(this.logRoot, `${timestamp}.txt`), formatTextReport(report));
  }

  writeStepSummary(report) {
    const statusHeading = report.budgetLimited && report.resumable
      ? '⏸️ scan paused (resumable)'
      : report.incomplete
        ? '⚠️ scan incomplete'
        : report.unresolvedHigh
          ? '🚨 unresolved findings'
          : report.findings.some((finding) => finding.severity === 'high')
            ? '✅ findings remediated'
            : '✅ clean';
    const markdown = [
      `## GitSentinel: ${statusHeading}`,
      `Mode \`${report.mode}\` · ${report.repos} repos · ${report.branches} branches (${report.resumed} resumed, ${report.skipped} unchanged)`,
      `High findings: ${report.findings.filter((finding) => finding.severity === 'high').length} · fixed in place: ${report.resolvedHigh} · unresolved: ${report.unresolvedHigh}`,
      ...(report.resumable ? [`Resumption checkpoint: ${report.resumptionLogPath}`] : []),
      ...(report.incompleteReasons.length ? [`Incomplete reasons: ${report.incompleteReasons.join('; ')}`] : []),
      ...(report.errors.length ? [`Error logs: ${report.errors.map((error) => error.logPath).join(', ')}`] : []),
      '',
      ...(report.findings.length
        ? ['| Repo | Branch | Path | Kind | Sev |', '|---|---|---|---|---|', ...report.findings.map((finding) => `| ${finding.repo} | ${finding.branch} | \`${finding.path}\` | ${finding.kind} | ${finding.severity} |`)]
        : []),
      '',
      ...report.actions.map((action) => {
        const pathDetails = actionPathDetails(action);
        return `- ${action.repo}@${action.branch}: ${action.result}${pathDetails ? ` (${pathDetails})` : ''}`;
      }),
    ].join('\n');
    if (this.stepSummaryPath) fs.appendFileSync(this.stepSummaryPath, `${markdown}\n`);
    this.logger.log(markdown);
  }
}
