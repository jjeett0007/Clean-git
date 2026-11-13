import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BudgetError,
  GitHubApiClient,
  loadTreeData,
  MAX_API_BLOB_BYTES,
} from '../src/github/github-api-client.mjs';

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

test('reads oversized blobs through the REST API when within its size limit', async () => {
  const content = 'const safe = true;\n';
  const sha = 'a'.repeat(40);
  const client = new GitHubApiClient({
    token: 'test-token',
    fetchImplementation: async (url) => {
      assert.equal(url, `https://api.github.com/repos/owner/repo/git/blobs/${sha}`);
      return {
        status: 200,
        headers: new Headers({ 'x-ratelimit-remaining': '4999' }),
        async json() {
          return {
            content: Buffer.from(content).toString('base64'),
            encoding: 'base64',
            sha,
            size: Buffer.byteLength(content),
          };
        },
      };
    },
  });

  assert.equal(await client.getBlobText('owner/repo', sha, Buffer.byteLength(content)), content);
});

test('does not request blobs above the API limit or after the budget reserve is reached', async () => {
  let fetchCount = 0;
  const client = new GitHubApiClient({
    token: 'test-token',
    fetchImplementation: async () => {
      fetchCount++;
      return { status: 200, headers: new Headers(), async json() { return {}; } };
    },
  });

  assert.equal(await client.getBlobText('owner/repo', 'too-large', MAX_API_BLOB_BYTES + 1), null);
  client.remaining = 39;
  await assert.rejects(client.getBlobText('owner/repo', 'budget-limited', 40_000_000), BudgetError);
  assert.equal(fetchCount, 0);
});
