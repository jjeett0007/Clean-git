import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ScanConfig,
  selectBranches,
  selectRepositories,
} from '../src/config/scan-config.mjs';

test('creates immutable configuration with the default and bounded worker concurrency', () => {
  const defaults = ScanConfig.fromEnvironment({});
  assert.equal(defaults.mode, 'fix');
  assert.equal(defaults.concurrency, 8);
  assert.equal(defaults.apiConcurrency, 16);
  assert.ok(Object.isFrozen(defaults));
  assert.ok(Object.isFrozen(defaults.exclude));

  const configured = ScanConfig.fromEnvironment({
    SENTINEL_MODE: 'FIX-COLLAB-PRIVATE',
    SENTINEL_CONCURRENCY: '40',
    SENTINEL_EXCLUDE: 'Owner/Repo, org',
    SENTINEL_EXTRA_REPOS: 'Owner/Repo',
  });
  assert.equal(configured.mode, 'fix-collab-private');
  assert.equal(configured.concurrency, 16);
  assert.deepEqual(configured.exclude, ['owner/repo', 'org']);
  assert.deepEqual(configured.extraRepositories, ['Owner/Repo']);
});

test('fix modes select common branches while other modes retain every branch', () => {
  const branches = ['main', 'master', 'develop', 'staging', 'development', 'feature/login']
    .map((name) => ({ name }));
  const commonBranches = ['main', 'master', 'develop', 'staging', 'development'];

  for (const mode of ['fix', 'fix-private', 'fix-public', 'fix-collab-private', 'fix-collab-public']) {
    assert.deepEqual(selectBranches(branches, mode).map((branch) => branch.name), commonBranches);
  }
  assert.equal(selectBranches(branches, 'fix-all'), branches);
  assert.equal(selectBranches(branches, 'pr'), branches);
});

test('private and public fix modes select only repositories with matching visibility', () => {
  const repos = [
    { full_name: 'owner/private', private: true },
    { full_name: 'owner/public', private: false },
  ];

  assert.deepEqual(selectRepositories(repos, 'fix-private'), [repos[0]]);
  assert.deepEqual(selectRepositories(repos, 'fix-public'), [repos[1]]);
  assert.equal(selectRepositories(repos, 'fix'), repos);
});

test('collaborator fix modes select writable, non-owned repositories by visibility', () => {
  const repos = [
    { full_name: 'me/private', private: true, owner: { login: 'me' }, permissions: { push: true } },
    { full_name: 'org/private', private: true, owner: { login: 'org' }, permissions: { push: true } },
    { full_name: 'inviter/private', private: true, owner: { login: 'inviter' }, permissions: { push: true } },
    { full_name: 'org/public', private: false, owner: { login: 'org' }, permissions: { push: true } },
    { full_name: 'inviter/public', private: false, owner: { login: 'inviter' }, permissions: { push: true } },
    { full_name: 'org/read-only', private: true, owner: { login: 'org' }, permissions: { push: false } },
  ];

  assert.deepEqual(selectRepositories(repos, 'fix-collab-private', 'me'), [repos[1], repos[2]]);
  assert.deepEqual(selectRepositories(repos, 'fix-collab-public', 'me'), [repos[3], repos[4]]);
  assert.throws(() => selectRepositories(repos, 'fix-collab-private'), /account login is required/);
});
