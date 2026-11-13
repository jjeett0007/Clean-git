import test from 'node:test';
import assert from 'node:assert/strict';
import { GitSentinelScanner } from '../src/scanning/git-sentinel-scanner.mjs';

function createScanner({ getAllPages = async () => [] } = {}) {
  let clearAllCalls = 0;
  let clearStateCalls = 0;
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
      clear: () => { clearStateCalls++; },
    },
    resumptionStore: {
      pathFor: ({ mode, login }) => `scan-logs/resumptions/${mode}-${login}.jsonl`,
      load: () => ({ completed: new Map(), existed: false }),
      append: (_path, event) => events.push(event),
      clearAll: () => { clearAllCalls++; },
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

  return {
    scanner,
    clearAllCalls: () => clearAllCalls,
    clearStateCalls: () => clearStateCalls,
    events,
    messages,
  };
}

test('clears scan state and all choice resumption data after scan completion', async () => {
  const { scanner, clearAllCalls, clearStateCalls, messages } = createScanner();

  const result = await scanner.run();

  assert.equal(result.exitCode, 0);
  assert.equal(clearStateCalls(), 1);
  assert.equal(clearAllCalls(), 1);
  assert.ok(messages.some((message) => message.includes('Cleared .sentinel-state')));
  assert.ok(messages.some((message) => message.includes('Cleared resumption checkpoints for all choices')));
});

test('preserves the current choice resumption data when the scan pauses on an error', async () => {
  const { scanner, clearAllCalls, clearStateCalls, events } = createScanner({
    getAllPages: async () => {
      throw new Error('temporary API failure');
    },
  });

  const result = await scanner.run();

  assert.equal(result.exitCode, 1);
  assert.equal(clearStateCalls(), 0);
  assert.equal(clearAllCalls(), 0);
  assert.ok(events.some((event) => event.type === 'paused'));
});
