import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTreeData } from '../src/github/github-api-client.mjs';

test('handles GitHub empty trees locally and reports context for missing non-empty trees', async () => {
  let fetchCount = 0;
  const emptyTree = await loadTreeData(
    '4b825dc642cb6eb9a060e54bf8d69288fbee4904',
    'owner/repo',
    'main',
    async () => {
      fetchCount++;
      return { status: 404 };
    },
  );
  assert.deepEqual(emptyTree, { tree: [] });
  assert.equal(fetchCount, 0);

  await assert.rejects(
    loadTreeData('missing-tree-sha', 'owner/repo', 'main', async () => ({ status: 404 })),
    /Could not read tree missing-tree-sha from owner\/repo@main \(404\)/,
  );
});
