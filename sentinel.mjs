#!/usr/bin/env node
// GitSentinel (Actions edition)
// Scans repositories and mode-selected branches visible to your PAT for the injection:
//  - extensionless `init` payload + `node init` hooks in package.json
//  - injected `.env` (AUTH_API_KEY) and `.env` dropped from .gitignore
//  - atob(process.env.X) + eval loader, obfuscated blobs in *.config.js files
// Modes (SENTINEL_MODE): fix (common branches) | fix-private | fix-public | fix-collab-private | fix-collab-public | fix-all (all branches) | pr | report

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { SIG_VERSION, analyzeEntries } from './lib/scanner.mjs';
import { createLimiter, mapLimit } from './lib/parallel.mjs';

const COMMIT_MSG = 'security: remove injected malware [gitsentinel]';
const FIX_BRANCHES = new Set(['main', 'master', 'develop', 'staging', 'development']);
const FIX_MODES = new Set(['fix', 'fix-private', 'fix-public', 'fix-collab-private', 'fix-collab-public']);
const EMPTY_TREE_SHA = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const RESUMPTION_VERSION = 1;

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

function createResumptionScope(login) {
  return {
    mode: MODE,
    login: login.toLowerCase(),
    repository: SELF,
    exclude: [...EXCLUDE].sort(),
    extra: EXTRA.map((name) => name.toLowerCase()).sort(),
    decodeDepth: process.env.SENTINEL_DECODE_DEPTH ?? 'default',
    scannerVersion: SIG_VERSION,
  };
}

function getResumptionLogPath(scope) {
  const hash = createHash('sha256').update(JSON.stringify(scope)).digest('hex').slice(0, 20);
  return path.join('scan-logs', 'resumptions', `${hash}.jsonl`);
}

export function loadResumptionLog(logPath, scope) {
  const completed = new Map();
  if (!fs.existsSync(logPath)) {
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    fs.writeFileSync(logPath, `${JSON.stringify({
      type: 'header',
      version: RESUMPTION_VERSION,
      scope,
      createdAt: new Date().toISOString(),
    })}\n`);
    return { completed, existed: false };
  }

  const contents = fs.readFileSync(logPath, 'utf8');
  const lines = contents.split('\n');
  if (contents && !contents.endsWith('\n')) {
    lines.pop();
    fs.writeFileSync(logPath, `${lines.join('\n')}\n`);
    console.error(`Ignoring incomplete final event in resumption log ${logPath}`);
  }
  if (!lines[0]) throw new Error(`Resumption log ${logPath} is missing its header`);

  let header;
  try {
    header = JSON.parse(lines[0]);
  } catch (error) {
    throw new Error(`Invalid header in resumption log ${logPath}: ${error.message}`);
  }
  if (
    header.type !== 'header'
    || header.version !== RESUMPTION_VERSION
    || JSON.stringify(header.scope) !== JSON.stringify(scope)
  ) {
    throw new Error(`Resumption log ${logPath} does not match the current scan scope`);
  }

  for (const [index, line] of lines.slice(1).entries()) {
    if (!line) continue;
    let event;
    try {
      event = JSON.parse(line);
    } catch (error) {
      throw new Error(`Invalid event at line ${index + 2} in resumption log ${logPath}: ${error.message}`);
    }
    if (event.type === 'completed') {
      if (
        typeof event.repo !== 'string'
        || typeof event.branch !== 'string'
        || typeof event.sha !== 'string'
      ) {
        throw new Error(`Invalid completed-branch event at line ${index + 2} in ${logPath}`);
      }
      completed.set(JSON.stringify([event.repo, event.branch]), event.sha);
    } else if (!['started', 'resumed', 'paused'].includes(event.type)) {
      throw new Error(`Unknown event at line ${index + 2} in resumption log ${logPath}`);
    }
  }
  return { completed, existed: true };
}

export function appendResumptionEvent(logPath, event) {
  fs.appendFileSync(logPath, `${JSON.stringify(event)}\n`);
}

export async function loadTreeData(treeSha, repo, branch, fetchTree) {
  if (treeSha === EMPTY_TREE_SHA) return { tree: [] };

  const response = await fetchTree(treeSha);
  if (response.status !== 200 || !Array.isArray(response.data?.tree)) {
    throw new Error(`Could not read tree ${treeSha} from ${repo}@${branch} (${response.status})`);
  }
  return response.data;
}

export function formatTextReport(report) {
  const lines = [
    'GitSentinel scan report',
    `Started (UTC): ${report.startedAt}`,
    `Finished (UTC): ${report.finishedAt}`,
    `Mode: ${report.mode}`,
    `Repositories scanned: ${report.repos}`,
    `Branches scanned: ${report.branches}`,
    `Branches resumed: ${report.resumed ?? 0}`,
    `Unchanged branches skipped: ${report.skipped}`,
    `Scan incomplete: ${report.incomplete ? 'yes' : 'no'}`,
    ...(report.resumable ? [`Resumption checkpoint: ${report.resumptionLogPath}`] : []),
    `High findings fixed: ${report.resolvedHigh ?? 0}`,
    `High findings unresolved: ${report.unresolvedHigh ?? 0}`,
    ...(report.incompleteReasons?.length
      ? ['Incomplete reasons:', ...report.incompleteReasons.map((reason) => `- ${reason}`)]
      : []),
    ...(report.errors?.length ? [`Error logs: ${report.errors.map((error) => error.logPath).join(', ')}`] : []),
    ...(report.errors?.length
      ? ['Errors:', ...report.errors.map((error) => `- ${error.phase}: ${error.message} (details: ${error.logPath})`)]
      : []),
    ...(report.largeFilesLogPath ? [`Oversized files for manual fixing: ${report.largeFilesLogPath}`] : []),
    '',
    `Findings (${report.findings.length}):`,
  ];

  if (report.findings.length) {
    for (const f of report.findings) {
      lines.push(`- [${f.severity.toUpperCase()}] ${f.repo}@${f.branch}: ${f.path}`);
      lines.push(`  Kind: ${f.kind}`);
      lines.push(`  Details: ${f.detail}`);
    }
  } else {
    lines.push('- None');
  }

  lines.push('', 'Fixes and other actions:');
  if (report.actions.length) {
    for (const a of report.actions) {
      const fixedPaths = a.fixedPaths?.length ? ` (changed: ${a.fixedPaths.join(', ')})` : '';
      lines.push(`- ${a.repo}@${a.branch}: ${a.result}${fixedPaths}`);
    }
  } else {
    lines.push('- No fixes or other actions were performed');
  }

  return lines.join('\n') + '\n';
}

function saveTextReport(report) {
  const dir = 'scan-logs';
  fs.mkdirSync(dir, { recursive: true });
  const timestamp = report.startedAt.replace(/[:.]/g, '-');
  fs.writeFileSync(path.join(dir, `${timestamp}.txt`), formatTextReport(report));
}

export function saveLargeFilesLog(report, logRoot = 'scan-logs') {
  const findings = report.findings.filter((finding) => finding.kind === 'file-too-large');
  if (!findings.length) return null;

  const dir = path.join(logRoot, 'large-files');
  fs.mkdirSync(dir, { recursive: true });
  const timestamp = report.startedAt.replace(/[:.]/g, '-');
  const logPath = path.join(dir, `${timestamp}.txt`);
  const lines = [
    'GitSentinel files too large to scan (manual fixing required)',
    `Started (UTC): ${report.startedAt}`,
    `Mode: ${report.mode}`,
    '',
    ...findings.map((finding) => `- ${finding.repo}@${finding.branch}: ${finding.path} (${finding.detail})`),
    '',
  ];
  fs.writeFileSync(logPath, lines.join('\n'));
  return logPath;
}

function saveErrorLog(error, phase) {
  const dir = path.join('scan-logs', 'errors');
  fs.mkdirSync(dir, { recursive: true });
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const logPath = path.join(dir, `${timestamp}.txt`);
  const name = error instanceof Error ? error.name : 'NonErrorThrown';
  const message = error instanceof Error ? error.message : String(error);
  const stack = error instanceof Error && error.stack ? error.stack : 'No stack trace available';
  fs.writeFileSync(logPath, [
    `Timestamp (UTC): ${new Date().toISOString()}`,
    `Phase: ${phase}`,
    `Error: ${name}`,
    `Message: ${message}`,
    '',
    'Stack:',
    stack,
    '',
  ].join('\n'));
  return logPath;
}

// ───────────────────────── GitHub API ─────────────────────────
class BudgetError extends Error {}
const TOKEN = process.env.SENTINEL_PAT;
const MODE = (process.env.SENTINEL_MODE || 'fix').toLowerCase();
const SELF = (process.env.GITHUB_REPOSITORY || '').toLowerCase();
const EXCLUDE = (process.env.SENTINEL_EXCLUDE || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const EXTRA = (process.env.SENTINEL_EXTRA_REPOS || '').split(',').map((s) => s.trim()).filter(Boolean);
const STATE_PATH = '.sentinel-state/state.json';
const CONCURRENCY = Math.max(1, Math.min(16, Number.parseInt(process.env.SENTINEL_CONCURRENCY || '8', 10) || 8));
const apiLimit = createLimiter(16);
let remaining = 5000;
let requestsInFlight = 0;
const BLOB_CACHE_LIMIT = 128;

async function gh(p, { method = 'GET', body } = {}) {
  return apiLimit(async () => {
    if (remaining - requestsInFlight < 40) {
      throw new BudgetError(`GitHub API request budget exhausted (remaining: ${remaining}, in flight: ${requestsInFlight}, reserve: 40)`);
    }
    requestsInFlight++;
    try {
      const res = await fetch(p.startsWith('http') ? p : `https://api.github.com${p}`, {
        method,
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'gitsentinel-actions',
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      const rem = res.headers.get('x-ratelimit-remaining');
      if (rem !== null) remaining = Math.min(remaining, Number(rem));
      if (res.status === 403 && remaining < 40) {
        throw new BudgetError(`GitHub API rate limit exhausted (remaining: ${remaining})`);
      }
      let data = null;
      try { data = await res.json(); } catch { /* empty body */ }
      return { status: res.status, data, link: res.headers.get('link') || '' };
    } finally {
      requestsInFlight--;
    }
  });
}

async function paged(p) {
  const out = [];
  let url = p + (p.includes('?') ? '&' : '?') + 'per_page=100';
  while (url) {
    const r = await gh(url);
    if (r.status !== 200 || !Array.isArray(r.data)) {
      throw new Error(`GitHub API pagination failed (${r.status}) for ${url}`);
    }
    out.push(...r.data);
    const m = /<([^>]+)>;\s*rel="next"/.exec(r.link);
    url = m ? m[1] : null;
  }
  return out;
}

function createBlobFetcher(repo) {
  const cache = new Map();
  return async (sha) => {
    let request = cache.get(sha);
    if (request) {
      cache.delete(sha);
      cache.set(sha, request);
      return request;
    }

    request = (async () => {
      const response = await gh(`/repos/${repo}/git/blobs/${sha}`);
      if (response.status !== 200 || response.data?.encoding !== 'base64') {
        throw new Error(`Could not read blob ${sha} from ${repo} (${response.status})`);
      }
      return Buffer.from(response.data.content, 'base64').toString('utf8');
    })();
    cache.set(sha, request);
    while (cache.size > BLOB_CACHE_LIMIT) cache.delete(cache.keys().next().value);
    request.catch(() => {
      if (cache.get(sha) === request) cache.delete(sha);
    });
    return request;
  };
}

async function commitFixes(repo, headSha, treeSha, fixes) {
  const tree = [];
  for (const f of fixes) {
    if (f.content === null) {
      tree.push({ path: f.path, mode: f.mode, type: 'blob', sha: null });
    } else {
      const b = await gh(`/repos/${repo}/git/blobs`, { method: 'POST', body: { content: f.content, encoding: 'utf-8' } });
      if (b.status !== 201) throw new Error(`blob create failed (${b.status})`);
      tree.push({ path: f.path, mode: f.mode, type: 'blob', sha: b.data.sha });
    }
  }
  const t = await gh(`/repos/${repo}/git/trees`, { method: 'POST', body: { base_tree: treeSha, tree } });
  if (t.status !== 201) throw new Error(`tree create failed (${t.status})`);
  const c = await gh(`/repos/${repo}/git/commits`, { method: 'POST', body: { message: COMMIT_MSG, tree: t.data.sha, parents: [headSha] } });
  if (c.status !== 201) throw new Error(`commit create failed (${c.status})`);
  return c.data.sha;
}

async function openFixPR(repo, branch, headSha, commitSha, findings) {
  const ref = `sentinel/fix-${branch.replace(/[^\w.-]+/g, '-')}-${headSha.slice(0, 7)}`;
  const r = await gh(`/repos/${repo}/git/refs`, { method: 'POST', body: { ref: `refs/heads/${ref}`, sha: commitSha } });
  if (r.status === 422) return `fix branch ${ref} already exists`;
  if (r.status !== 201) return `could not create fix branch (${r.status})`;
  const lines = findings.map((f) => `- \`${f.path}\`: ${f.kind} (${f.detail})`).join('\n');
  const p = await gh(`/repos/${repo}/pulls`, {
    method: 'POST',
    body: { title: `security: remove malware from ${branch}`, head: ref, base: branch, body: `Automated cleanup by GitSentinel.\n\n${lines}\n\nReview the diff before merging.` },
  });
  return p.status === 201 ? `opened PR ${p.data.html_url}` : `fix branch pushed, PR failed (${p.status})`;
}

// ───────────────────────── state ─────────────────────────
function loadState() {
  try {
    const s = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
    if (s.version === SIG_VERSION) return { heads: s.heads || {}, clean: new Set(s.clean || []) };
  } catch { /* first run */ }
  return { heads: {}, clean: new Set() };
}
function saveState(state) {
  fs.mkdirSync(path.dirname(STATE_PATH), { recursive: true });
  const clean = [...state.clean].slice(-150000);
  fs.writeFileSync(STATE_PATH, JSON.stringify({ version: SIG_VERSION, heads: state.heads, clean }));
}

// ───────────────────────── main ─────────────────────────
async function main() {
  const state = loadState();
  const report = {
    startedAt: new Date().toISOString(),
    mode: MODE,
    repos: 0,
    branches: 0,
    skipped: 0,
    incomplete: false,
    incompleteReasons: [],
    resumed: 0,
    resumable: false,
    budgetLimited: false,
    resolvedHigh: 0,
    unresolvedHigh: 0,
    findings: [],
    actions: [],
    errors: [],
  };

  let phase = 'startup';
  let resumptionScope;
  let resumptionLogPath;
  let resumptionReady = false;
  let scanCompleted = false;
  let completedBranches = new Map();
  const recordCompletedBranch = (repo, branch, sha) => {
    appendResumptionEvent(resumptionLogPath, {
      type: 'completed',
      repo,
      branch,
      sha,
      at: new Date().toISOString(),
    });
    const key = JSON.stringify([repo, branch]);
    completedBranches.delete(key);
    completedBranches.set(key, sha);
  };

  try {
    if (!TOKEN) throw new Error('SENTINEL_PAT is not set');

    phase = 'authentication';
    const me = await gh('/user');
    if (me.status !== 200) throw new Error(`GitHub authentication failed (${me.status})`);
    const login = me.data?.login;
    if (typeof login !== 'string' || !login.trim()) {
      throw new Error('GitHub authentication response did not include the account login');
    }
    console.log(`Authenticated as ${login} | mode=${MODE}`);
    resumptionScope = createResumptionScope(login);
    resumptionLogPath = getResumptionLogPath(resumptionScope);
    const previousResumption = loadResumptionLog(resumptionLogPath, resumptionScope);
    completedBranches = previousResumption.completed;
    resumptionReady = true;
    appendResumptionEvent(resumptionLogPath, {
      type: previousResumption.existed ? 'resumed' : 'started',
      at: new Date().toISOString(),
      completedBranches: completedBranches.size,
    });
    if (previousResumption.existed) {
      console.log(`Resuming ${completedBranches.size} completed branch(es) from ${resumptionLogPath}`);
    }

    phase = 'repository discovery';
    let repos = await paged('/user/repos?affiliation=owner,collaborator,organization_member&visibility=all&sort=pushed');
    const known = new Set(repos.map((r) => r.full_name.toLowerCase()));
    for (const name of EXTRA) {
      if (known.has(name.toLowerCase())) continue;
      const r = await gh(`/repos/${name}`);
      if (r.status === 200) repos.push(r.data);
      else throw new Error(`Could not load extra repository ${name} (${r.status})`);
    }
    repos = selectRepositories(repos, MODE, login).filter((r) => {
      const n = r.full_name.toLowerCase();
      return n !== SELF && !EXCLUDE.includes(n) && !EXCLUDE.includes(r.owner.login.toLowerCase());
    });

    phase = 'repository and branch scanning';
    await mapLimit(repos, CONCURRENCY, async (repo) => {
      const full = repo.full_name;
      report.repos++;
      const canFix = MODE !== 'report' && repo.permissions?.push && !repo.archived;
      const branches = selectBranches(await paged(`/repos/${full}/branches`), MODE);
      const treeCache = new Map();
      const fetchText = createBlobFetcher(full);

      await mapLimit(branches, CONCURRENCY, async (br) => {
        if (br.name.startsWith('sentinel/')) return;
        report.branches++;
        const key = `${full}#${br.name}`;
        const resumeKey = JSON.stringify([full, br.name]);
        if (completedBranches.get(resumeKey) === br.commit.sha) {
          report.resumed++;
          return;
        }
        if (state.heads[key] === br.commit.sha) {
          report.skipped++;
          recordCompletedBranch(full, br.name, br.commit.sha);
          return;
        }

        const commit = await gh(`/repos/${full}/git/commits/${br.commit.sha}`);
        if (commit.status !== 200) throw new Error(`Could not read commit ${br.commit.sha} (${commit.status})`);
        const treeSha = commit.data.tree.sha;

        let resultPromise = treeCache.get(treeSha);
        if (!resultPromise) {
          resultPromise = (async () => {
            const tree = await loadTreeData(
              treeSha,
              full,
              br.name,
              (sha) => gh(`/repos/${full}/git/trees/${sha}?recursive=1`),
            );
            const result = await analyzeEntries(tree.tree, fetchText, state.clean);
            if (tree.truncated) {
              result.findings.push({ path: '(tree)', kind: 'truncated', severity: 'low', detail: 'tree too large, scan incomplete' });
              result.incomplete = true;
              result.incompleteReasons.push('recursive Git tree response was truncated');
            }
            result.newClean.forEach((sha) => state.clean.add(sha));
            return result;
          })();
          treeCache.set(treeSha, resultPromise);
        }
        const res = await resultPromise;
        if (res.incomplete) {
          report.incomplete = true;
          report.incompleteReasons.push(...res.incompleteReasons.map((reason) => `${full}@${br.name}: ${reason}`));
        }

        if (!res.findings.length) {
          state.heads[key] = br.commit.sha;
          recordCompletedBranch(full, br.name, br.commit.sha);
          return;
        }

        for (const f of res.findings) report.findings.push({ repo: full, branch: br.name, ...f });
        const high = res.findings.some((f) => f.severity === 'high');
        console.log(`${full}@${br.name}: ${res.findings.length} finding(s)${high ? ' [HIGH]' : ''}`);
        for (const finding of res.findings.filter((item) => item.kind.startsWith('decoded-'))) {
          console.log(`  -> ${finding.path}: ${finding.detail}`);
        }

        if (!high && !res.fixes.length && !res.incomplete) {
          state.heads[key] = br.commit.sha;
          recordCompletedBranch(full, br.name, br.commit.sha);
          return;
        }
        if (!res.fixes.length) {
          recordCompletedBranch(full, br.name, br.commit.sha);
          return;
        }
        if (!canFix) {
          report.actions.push({ repo: full, branch: br.name, result: 'report only (mode or permissions)' });
          recordCompletedBranch(full, br.name, br.commit.sha);
          return;
        }

        try {
          const commitSha = await commitFixes(full, br.commit.sha, treeSha, res.fixes);
          let result;
          if ((FIX_MODES.has(MODE) || MODE === 'fix-all') && !br.protected) {
            const u = await gh(`/repos/${full}/git/refs/heads/${encodeURI(br.name)}`, { method: 'PATCH', body: { sha: commitSha, force: false } });
            result = u.status === 200 ? 'fixed in place' : await openFixPR(full, br.name, br.commit.sha, commitSha, res.findings);
            if (u.status === 200) state.heads[key] = commitSha;
          } else {
            result = await openFixPR(full, br.name, br.commit.sha, commitSha, res.findings);
          }
          report.actions.push({
            repo: full,
            branch: br.name,
            result,
            ...(result === 'fixed in place' ? { fixedPaths: res.fixes.map((fix) => fix.path) } : {}),
          });
          console.log(`  -> ${result}`);
        } catch (e) {
          if (e instanceof BudgetError) throw e;
          report.actions.push({ repo: full, branch: br.name, result: `fix failed: ${e.message}` });
        }
        recordCompletedBranch(full, br.name, state.heads[key] || br.commit.sha);
      });
    });
    scanCompleted = true;
  } catch (e) {
    report.incomplete = true;
    report.budgetLimited = e instanceof BudgetError;
    const message = e instanceof Error ? e.message : String(e);
    const logPath = saveErrorLog(e, phase);
    report.errors.push({ phase, message, logPath });
    report.incompleteReasons.push(`${phase}: ${message}`);
    console.error(`GitSentinel error during ${phase}: ${message}. Details: ${logPath}`);
    if (resumptionReady) {
      try {
        const lastCompleted = [...completedBranches.entries()].at(-1);
        const lastScanned = lastCompleted
          ? {
            repo: JSON.parse(lastCompleted[0])[0],
            branch: JSON.parse(lastCompleted[0])[1],
            sha: lastCompleted[1],
          }
          : null;
        appendResumptionEvent(resumptionLogPath, {
          type: 'paused',
          at: new Date().toISOString(),
          reason: message,
          lastScanned,
        });
        report.resumable = true;
        report.resumptionLogPath = resumptionLogPath;
      } catch (checkpointError) {
        const checkpointMessage = checkpointError instanceof Error ? checkpointError.message : String(checkpointError);
        report.incompleteReasons.push(`could not save resumption checkpoint: ${checkpointMessage}`);
        console.error(`Could not save resumption checkpoint: ${checkpointMessage}`);
      }
    }
  } finally {
    saveState(state);
  }

  if (scanCompleted && resumptionReady) fs.rmSync(resumptionLogPath, { force: true });

  report.incompleteReasons = [...new Set(report.incompleteReasons)];
  const fixedPaths = new Set(report.actions
    .filter((action) => action.result === 'fixed in place')
    .flatMap((action) => action.fixedPaths.map((filePath) => `${action.repo}@${action.branch}:${filePath}`)));
  const high = report.findings.filter((finding) => finding.severity === 'high');
  const unresolvedHigh = high.filter((finding) => (
    finding.kind === 'manual-review'
    || !fixedPaths.has(`${finding.repo}@${finding.branch}:${finding.path}`)
  ));
  report.resolvedHigh = high.length - unresolvedHigh.length;
  report.unresolvedHigh = unresolvedHigh.length;

  report.finishedAt = new Date().toISOString();
  report.largeFilesLogPath = saveLargeFilesLog(report) ?? undefined;
  fs.writeFileSync('report.json', JSON.stringify(report, null, 2));
  saveTextReport(report);

  const statusHeading = report.budgetLimited && report.resumable
    ? '⏸️ scan paused (resumable)'
    : report.incomplete
      ? '⚠️ scan incomplete'
      : report.unresolvedHigh
        ? '🚨 unresolved findings'
        : high.length
          ? '✅ findings remediated'
          : '✅ clean';
  const md = [
    `## GitSentinel: ${statusHeading}`,
    `Mode \`${MODE}\` · ${report.repos} repos · ${report.branches} branches (${report.resumed} resumed, ${report.skipped} unchanged)`,
    `High findings: ${high.length} · fixed in place: ${report.resolvedHigh} · unresolved: ${report.unresolvedHigh}`,
    ...(report.resumable ? [`Resumption checkpoint: ${report.resumptionLogPath}`] : []),
    ...(report.incompleteReasons.length ? [`Incomplete reasons: ${report.incompleteReasons.join('; ')}`] : []),
    ...(report.errors.length ? [`Error logs: ${report.errors.map((error) => error.logPath).join(', ')}`] : []),
    '',
    ...(report.findings.length ? ['| Repo | Branch | Path | Kind | Sev |', '|---|---|---|---|---|', ...report.findings.map((f) => `| ${f.repo} | ${f.branch} | \`${f.path}\` | ${f.kind} | ${f.severity} |`)] : []),
    '',
    ...report.actions.map((a) => {
      const fixedPaths = a.fixedPaths?.length ? ` (${a.fixedPaths.join(', ')})` : '';
      return `- ${a.repo}@${a.branch}: ${a.result}${fixedPaths}`;
    }),
  ].join('\n');
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
  console.log(md);

  const failureReasons = [];
  if (report.unresolvedHigh && !report.budgetLimited) {
    failureReasons.push(`${report.unresolvedHigh} high-severity finding(s) remain unresolved`);
  }
  if (report.incomplete && (!report.budgetLimited || !report.resumable)) {
    failureReasons.push(`scan incomplete${report.incompleteReasons.length ? `: ${report.incompleteReasons.join('; ')}` : ''}`);
  }
  if (failureReasons.length) {
    console.error(`GitSentinel failed: ${failureReasons.join('; ')}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    const message = error instanceof Error ? error.message : String(error);
    try {
      const logPath = saveErrorLog(error, 'fatal');
      console.error(`GitSentinel fatal error: ${message}. Details: ${logPath}`);
    } catch (logError) {
      console.error(`GitSentinel fatal error: ${message}; could not write error log.`);
      console.error(logError);
    }
    process.exitCode = 1;
  });
}
