import { SIG_VERSION } from '../scanning/scan-constants.mjs';

export const FIX_BRANCHES = new Set(['main', 'master', 'develop', 'staging', 'development']);
export const FIX_MODES = new Set(['fix', 'fix-private', 'fix-public', 'fix-collab-private', 'fix-collab-public']);

function parseConcurrency(rawValue) {
  const parsed = Number.parseInt(rawValue || '8', 10) || 8;
  return Math.max(1, Math.min(16, parsed));
}

function parseList(rawValue, normalize = (value) => value) {
  return (rawValue || '').split(',').map((value) => normalize(value.trim())).filter(Boolean);
}

/** Immutable runtime settings shared by the scanner's application services. */
export class ScanConfig {
  constructor(values) {
    Object.assign(this, {
      ...values,
      exclude: Object.freeze([...values.exclude]),
      extraRepositories: Object.freeze([...values.extraRepositories]),
    });
    Object.freeze(this);
  }

  static fromEnvironment(env = process.env) {
    return new ScanConfig({
      token: env.SENTINEL_PAT,
      mode: (env.SENTINEL_MODE || 'fix').toLowerCase(),
      repository: (env.GITHUB_REPOSITORY || '').toLowerCase(),
      exclude: parseList(env.SENTINEL_EXCLUDE, (value) => value.toLowerCase()),
      extraRepositories: parseList(env.SENTINEL_EXTRA_REPOS),
      concurrency: parseConcurrency(env.SENTINEL_CONCURRENCY),
      apiConcurrency: 16,
      statePath: '.sentinel-state/state.json',
      scanLogRoot: 'scan-logs',
      resumptionLogRoot: 'scan-logs/resumptions',
      decodeDepth: env.SENTINEL_DECODE_DEPTH ?? 'default',
      stepSummaryPath: env.GITHUB_STEP_SUMMARY,
      scannerVersion: SIG_VERSION,
    });
  }

  createResumptionScope(login) {
    return {
      mode: this.mode,
      login: login.toLowerCase(),
      repository: this.repository,
      exclude: [...this.exclude].sort(),
      extra: this.extraRepositories.map((name) => name.toLowerCase()).sort(),
      decodeDepth: this.decodeDepth,
      scannerVersion: this.scannerVersion,
    };
  }
}

export function selectBranches(branches, mode) {
  if (!FIX_MODES.has(mode)) return branches;
  return branches.filter((branch) => FIX_BRANCHES.has(branch.name.toLowerCase()));
}

export function selectRepositories(repos, mode, login) {
  if (mode === 'fix-private') return repos.filter((repo) => repo.private === true);
  if (mode === 'fix-public') return repos.filter((repo) => repo.private === false);
  if (mode === 'fix-collab-private' || mode === 'fix-collab-public') {
    if (typeof login !== 'string' || !login.trim()) {
      throw new Error('GitHub account login is required for collaborator fix modes');
    }
    const visibility = mode === 'fix-collab-private';
    const account = login.toLowerCase();
    return repos.filter((repo) => (
      repo.private === visibility
      && repo.owner?.login?.toLowerCase() !== account
      && repo.permissions?.push === true
    ));
  }
  return repos;
}
