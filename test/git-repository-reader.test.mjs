import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { GitRepositoryReader } from '../src/github/git-repository-reader.mjs';
import { MAX_FILE_BYTES } from '../src/scanning/scan-constants.mjs';

function runGit(directory, args) {
  return execFileSync('git', ['-C', directory, ...args], { encoding: 'utf8' }).trim();
}

test('reads shallow-fetched Git trees and identifies oversized blobs', async () => {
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
    Buffer.alloc(MAX_FILE_BYTES + 1, 'x'),
  );
  runGit(workingDirectory, ['add', '.']);
  runGit(workingDirectory, ['commit', '--quiet', '-m', 'fixture']);
  const headSha = runGit(workingDirectory, ['rev-parse', 'HEAD']);

  execFileSync('git', ['clone', '--quiet', '--bare', workingDirectory, remoteDirectory]);
  execFileSync('git', ['--git-dir', remoteDirectory, 'config', 'uploadpack.allowFilter', 'true']);
  const reader = new GitRepositoryReader({
    token: 'test-token',
    repository: 'owner/repo',
    remoteUrl: remoteDirectory,
    maxBlobBytes: MAX_FILE_BYTES,
  });

  try {
    await reader.prepare([{ name: 'main', commit: { sha: headSha } }]);
    const treeSha = await reader.getCommitTreeSha(headSha);
    const tree = await reader.loadTreeData(treeSha);
    const safeEntry = tree.tree.find((entry) => entry.path === 'src/safe.js');
    const secondEntry = tree.tree.find((entry) => entry.path === 'src/second.ts');
    const largeEntry = tree.tree.find((entry) => entry.path === 'src/large.js');
    const fetchText = reader.createBlobFetcher();

    assert.ok(safeEntry);
    assert.ok(secondEntry);
    assert.ok(largeEntry);
    assert.equal(largeEntry.size, MAX_FILE_BYTES + 1);
    assert.deepEqual(await Promise.all([fetchText(safeEntry.sha), fetchText(secondEntry.sha)]), [
      'const safe = true;\n',
      'export const second = 2;\n',
    ]);
    if (reader.omittedBlobShas.has(largeEntry.sha)) {
      assert.equal(await fetchText(largeEntry.sha), null);
    }
  } finally {
    await reader.close();
    rmSync(root, { recursive: true, force: true });
  }
});
