import test from 'node:test';
import assert from 'node:assert/strict';
import { GitSentinelScanner } from '../src/scanning/git-sentinel-scanner.mjs';

function createScanner({ getAllPages = async () => [] } = {}) {
  const clearedPaths = [];
  const events = [];
  const messages = [];
  const config = {
    token: 'token',
    mode: 'fix-private',
    repository: 'owner/sentinel',
    exclude: [],
    extraRepositories: [],
    createResumptionScope(login) {
      return { mode: this.mode, login: login.toLowerCase() };
    },
  };
  const scanner = new GitSentinelScanner({
    config,
    apiClient: {
      async request() {
        return { status: 200, data: { login: 'Operator' } };
      },
      getAllPages,
    },
    fixService: {},
    stateStore: {
      load: () => ({ heads: {}, clean: new Set() }),
      save() {},
    },
    resumptionStore: {
      pathFor: ({ mode, login }) => `scan-logs/resumptions/${mode}-${login}.jsonl`,
      load: () => ({ completed: new Map(), existed: false }),
      append: (_path, event) => events.push(event),
      clear: (logPath) => clearedPaths.push(logPath),
    },
    reportWriter: {
      saveReport() {},
      saveError: () => 'scan-logs/errors/error.txt',
      writeStepSummary() {},
    },
    analyzeEntries: async () => ({ findings: [], fixes: [], incomplete: false }),
    logger: {
      log: (message) => messages.push(message),
      error: (message) => messages.push(message),
    },
  });

  return { scanner, clearedPaths, events, messages };
}

test('clears only the current choice resumption data after scan completion', async () => {
  const { scanner, clearedPaths, messages } = createScanner();

  const result = await scanner.run();

  assert.equal(result.exitCode, 0);
  assert.deepEqual(clearedPaths, ['scan-logs/resumptions/fix-private-operator.jsonl']);
  assert.ok(messages.some((message) => message.includes('Removed completed resumption data for fix-private')));
});

test('preserves the current choice resumption data when the scan pauses on an error', async () => {
  const { scanner, clearedPaths, events } = createScanner({
    getAllPages: async () => {
      throw new Error('temporary API failure');
    },
  });

  const result = await scanner.run();

  assert.equal(result.exitCode, 1);
  assert.deepEqual(clearedPaths, []);
  assert.ok(events.some((event) => event.type === 'paused'));
});
