import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ScanStateStore } from '../src/state/scan-state-store.mjs';

test('clear removes the scan-state directory', (context) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-state-'));
  context.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const statePath = path.join(root, '.sentinel-state', 'state.json');
  const store = new ScanStateStore(statePath, 1);

  store.save({ heads: { 'owner/repo#main': 'sha' }, clean: new Set(['blob']) });
  assert.equal(fs.existsSync(path.dirname(statePath)), true);

  store.clear();

  assert.equal(fs.existsSync(path.dirname(statePath)), false);
  assert.deepEqual(store.load(), { heads: {}, clean: new Set() });
});
