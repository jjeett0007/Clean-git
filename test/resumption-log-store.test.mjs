import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  appendResumptionEvent,
  loadResumptionLog,
  ResumptionLogStore,
} from '../src/state/resumption-log-store.mjs';

test('resumes completed branches only from a checkpoint with the same scope', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'gitsentinel-resumptions-'));
  const logPath = path.join(directory, 'resume.jsonl');
  const scope = {
    mode: 'fix-collab-private',
    login: 'me',
    exclude: [],
    extra: [],
  };

  try {
    const initial = loadResumptionLog(logPath, scope);
    assert.equal(initial.existed, false);
    appendResumptionEvent(logPath, {
      type: 'completed',
      repo: 'org/repo',
      branch: 'main',
      sha: 'head-sha',
      at: '2026-11-13T06:30:00.000Z',
    });

    const resumed = loadResumptionLog(logPath, scope);
    assert.equal(resumed.existed, true);
    assert.equal(resumed.completed.get(JSON.stringify(['org/repo', 'main'])), 'head-sha');
    assert.throws(() => loadResumptionLog(logPath, { ...scope, mode: 'fix-collab-public' }), /does not match/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('clears resumption logs for every choice without removing unrelated files', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'gitsentinel-resumptions-'));
  const scope = { mode: 'fix-private', login: 'me' };
  const store = new ResumptionLogStore(directory);

  try {
    const privateLog = store.pathFor(scope);
    const publicLog = store.pathFor({ ...scope, mode: 'fix-public' });
    store.load(privateLog, scope);
    store.load(publicLog, { ...scope, mode: 'fix-public' });
    const unrelatedFile = path.join(directory, 'notes.txt');
    writeFileSync(unrelatedFile, 'keep');

    store.clearAll();

    assert.equal(existsSync(privateLog), false);
    assert.equal(existsSync(publicLog), false);
    assert.equal(existsSync(unrelatedFile), true);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
