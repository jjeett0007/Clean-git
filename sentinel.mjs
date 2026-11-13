#!/usr/bin/env node

import { fileURLToPath } from 'node:url';
import { analyzeEntries } from './src/scanning/scanner.mjs';
import { ScanConfig, selectBranches, selectRepositories } from './src/config/scan-config.mjs';
import { GitHubApiClient, loadTreeData, BudgetError } from './src/github/github-api-client.mjs';
import { RepositoryFixService } from './src/github/repository-fix-service.mjs';
import { ScanReportWriter, formatTextReport, saveErrorLog, saveLargeFilesLog } from './src/reporting/scan-report-writer.mjs';
import { ResumptionLogStore, appendResumptionEvent, loadResumptionLog } from './src/state/resumption-log-store.mjs';
import { ScanStateStore } from './src/state/scan-state-store.mjs';
import { GitSentinelScanner } from './src/scanning/git-sentinel-scanner.mjs';

export {
  appendResumptionEvent,
  BudgetError,
  formatTextReport,
  loadResumptionLog,
  loadTreeData,
  saveLargeFilesLog,
  selectBranches,
  selectRepositories,
};

/** Builds the runtime dependency graph and starts one scan. */
export async function main(env = process.env) {
  const config = ScanConfig.fromEnvironment(env);
  const logger = console;
  const apiClient = new GitHubApiClient({
    token: config.token,
    concurrency: config.apiConcurrency,
  });
  const scanner = new GitSentinelScanner({
    config,
    apiClient,
    fixService: new RepositoryFixService(apiClient),
    stateStore: new ScanStateStore(config.statePath, config.scannerVersion),
    resumptionStore: new ResumptionLogStore(config.resumptionLogRoot, logger),
    reportWriter: new ScanReportWriter({
      logRoot: config.scanLogRoot,
      stepSummaryPath: config.stepSummaryPath,
      logger,
    }),
    analyzeEntries,
    logger,
  });
  const result = await scanner.run();
  if (result.exitCode) process.exitCode = result.exitCode;
  return result.report;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    const message = error instanceof Error ? error.message : String(error);
    try {
      const logPath = saveErrorLog(error, 'fatal');
      console.error(`GitSentinel fatal error: ${message}. Details: ${logPath}`);
    } catch (logError) {
      console.error(`GitSentinel fatal error: ${message}; could not write error log.`);
      console.error(logError);
    }
    process.exitCode = 1;
  });
}
