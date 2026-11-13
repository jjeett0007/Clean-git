import test from 'node:test';
import assert from 'node:assert/strict';
import { ScanConfig } from '../src/config/scan-config.mjs';
import { RepositoryScanner } from '../src/scanning/repository-scanner.mjs';

test('scans a fixable branch and uses its advertised head SHA for the fix commit', async () => {
  const config = ScanConfig.fromEnvironment({
    SENTINEL_MODE: 'fix',
    SENTINEL_CONCURRENCY: '1',
  });
  const branch = { name: 'main', commit: { sha: 'branch-head' }, protected: false };
  const requests = [];
  const apiClient = {
    async getAllPages(resource) {
      assert.equal(resource, '/repos/owner/repo/branches');
      return [branch];
    },
    createBlobFetcher() {
      return async () => '';
    },
    async request(resource, options) {
      requests.push({ resource, options });
      if (resource === '/repos/owner/repo/git/commits/branch-head') {
        return { status: 200, data: { sha: 'commit-response-sha', tree: { sha: 'tree-sha' } } };
      }
      return { status: 200, data: {} };
    },
    async loadTreeData() {
      return { tree: [] };
    },
  };
  let fixHeadSha;
  const fixService = {
    async createFixCommit(_repository, headSha) {
      fixHeadSha = headSha;
      return 'fixed-commit';
    },
  };
  const state = { heads: {}, clean: new Set() };
  const report = {
    repos: 0,
    branches: 0,
    resumed: 0,
    skipped: 0,
    incomplete: false,
    incompleteReasons: [],
    findings: [],
    actions: [],
  };
  const resumptionEvents = [];
  const scanner = new RepositoryScanner({
    config,
    apiClient,
    fixService,
    analyzeEntries: async () => ({
      findings: [{ path: 'init', kind: 'malicious-init', severity: 'high', detail: 'malware' }],
      fixes: [{ path: 'init', content: null, mode: '100644' }],
      incomplete: false,
      incompleteReasons: [],
      newClean: [],
    }),
    state,
    report,
    resumptionStore: { append: (_path, event) => resumptionEvents.push(event) },
    resumptionLogPath: 'resume.jsonl',
    completedBranches: new Map(),
    logger: { log() {} },
  });

  await scanner.scanRepositories([{
    full_name: 'owner/repo',
    archived: false,
    permissions: { push: true },
  }]);

  assert.equal(fixHeadSha, 'branch-head');
  assert.equal(state.heads['owner/repo#main'], 'fixed-commit');
  assert.equal(report.actions[0].result, 'fixed in place');
  assert.equal(report.findings[0].repo, 'owner/repo');
  assert.ok(requests.some(({ resource, options }) => (
    resource === '/repos/owner/repo/git/refs/heads/main' && options.method === 'PATCH'
  )));
  assert.equal(resumptionEvents.at(-1).sha, 'fixed-commit');
});
