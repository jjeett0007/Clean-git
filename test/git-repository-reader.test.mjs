import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { GitRepositoryReader } from '../src/github/git-repository-reader.mjs';

const TEST_BLOB_LIMIT = 32;

function runGit(directory, args) {
  return execFileSync('git', ['-C', directory, ...args], { encoding: 'utf8' }).trim();
}

test('reads shallow-fetched Git blobs and skips blobs marked oversized', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'gitsentinel-git-reader-'));
  const workingDirectory = path.join(root, 'working');
  const remoteDirectory = path.join(root, 'remote.git');
  mkdirSync(workingDirectory);
  execFileSync('git', ['init', '--quiet', '-b', 'main', workingDirectory]);
  runGit(workingDirectory, ['config', 'user.name', 'GitSentinel test']);
  runGit(workingDirectory, ['config', 'user.email', 'gitsentinel@example.invalid']);
  mkdirSync(path.join(workingDirectory, 'src'));
  writeFileSync(path.join(workingDirectory, 'src', 'safe.js'), 'const safe = true;\n');
  writeFileSync(path.join(workingDirectory, 'src', 'second.ts'), 'export const second = 2;\n');
  writeFileSync(
    path.join(workingDirectory, 'src', 'large.js'),
    Buffer.alloc(TEST_BLOB_LIMIT + 1, 'x'),
  );
  runGit(workingDirectory, ['add', '.']);
  runGit(workingDirectory, ['commit', '--quiet', '-m', 'fixture']);
  const headSha = runGit(workingDirectory, ['rev-parse', 'HEAD']);
  const safeSha = runGit(workingDirectory, ['rev-parse', 'HEAD:src/safe.js']);
  const secondSha = runGit(workingDirectory, ['rev-parse', 'HEAD:src/second.ts']);
  const largeSha = runGit(workingDirectory, ['rev-parse', 'HEAD:src/large.js']);

  execFileSync('git', ['clone', '--quiet', '--bare', workingDirectory, remoteDirectory]);
  execFileSync('git', ['--git-dir', remoteDirectory, 'config', 'uploadpack.allowFilter', 'true']);
  const reader = new GitRepositoryReader({
    token: 'test-token',
    repository: 'owner/repo',
    remoteUrl: remoteDirectory,
    maxBlobBytes: TEST_BLOB_LIMIT,
  });

  try {
    await reader.prepare([{ name: 'main', commit: { sha: headSha } }]);
    assert.ok(await reader.getCommitTreeSha(headSha));
    reader.markLargeBlobs([{ type: 'blob', sha: largeSha, size: TEST_BLOB_LIMIT + 1 }]);
    const fetchText = reader.createBlobFetcher();

    assert.deepEqual(await Promise.all([fetchText(safeSha), fetchText(secondSha)]), [
      'const safe = true;\n',
      'export const second = 2;\n',
    ]);
    assert.equal(await fetchText(largeSha), null);
  } finally {
    await reader.close();
    rmSync(root, { recursive: true, force: true });
  }
});
