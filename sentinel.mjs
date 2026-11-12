#!/usr/bin/env node
// GitSentinel (Actions edition)
// Scans repositories and mode-selected branches visible to your PAT for the injection:
//  - extensionless `init` payload + `node init` hooks in package.json
//  - injected `.env` (AUTH_API_KEY) and `.env` dropped from .gitignore
//  - atob(process.env.X) + eval loader, obfuscated blobs in *.config.js files
// Modes (SENTINEL_MODE): fix (common branches, direct commit) | fix-all (all branches, direct commit) | pr | report

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SIG_VERSION, analyzeEntries } from './lib/scanner.mjs';
import { createLimiter, mapLimit } from './lib/parallel.mjs';

const COMMIT_MSG = 'security: remove injected malware [gitsentinel]';
const FIX_BRANCHES = new Set(['main', 'master', 'develop', 'staging', 'development']);

export function selectBranches(branches, mode) {
  if (mode !== 'fix') return branches;
  return branches.filter((branch) => FIX_BRANCHES.has(branch.name.toLowerCase()));
}

export function formatTextReport(report) {
  const lines = [
    'GitSentinel scan report',
    `Started (UTC): ${report.startedAt}`,
    `Finished (UTC): ${report.finishedAt}`,
    `Mode: ${report.mode}`,
    `Repositories scanned: ${report.repos}`,
    `Branches scanned: ${report.branches}`,
    `Unchanged branches skipped: ${report.skipped}`,
    `Scan incomplete: ${report.incomplete ? 'yes' : 'no'}`,
    `High findings fixed: ${report.resolvedHigh ?? 0}`,
    `High findings unresolved: ${report.unresolvedHigh ?? 0}`,
    ...(report.incompleteReasons?.length
      ? ['Incomplete reasons:', ...report.incompleteReasons.map((reason) => `- ${reason}`)]
      : []),
    ...(report.errors?.length ? [`Error logs: ${report.errors.map((error) => error.logPath).join(', ')}`] : []),
    ...(report.errors?.length
      ? ['Errors:', ...report.errors.map((error) => `- ${error.phase}: ${error.message} (details: ${error.logPath})`)]
      : []),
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
const CONCURRENCY = Math.max(1, Math.min(16, Number.parseInt(process.env.SENTINEL_CONCURRENCY || '4', 10) || 4));
const apiLimit = createLimiter(8);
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
    resolvedHigh: 0,
    unresolvedHigh: 0,
    findings: [],
    actions: [],
    errors: [],
  };

  let phase = 'startup';
  try {
    if (!TOKEN) throw new Error('SENTINEL_PAT is not set');

    phase = 'authentication';
    const me = await gh('/user');
    if (me.status !== 200) throw new Error(`GitHub authentication failed (${me.status})`);
    console.log(`Authenticated as ${me.data?.login} | mode=${MODE}`);

    phase = 'repository discovery';
    let repos = await paged('/user/repos?affiliation=owner,collaborator,organization_member&visibility=all&sort=pushed');
    const known = new Set(repos.map((r) => r.full_name.toLowerCase()));
    for (const name of EXTRA) {
      if (known.has(name.toLowerCase())) continue;
      const r = await gh(`/repos/${name}`);
      if (r.status === 200) repos.push(r.data);
      else throw new Error(`Could not load extra repository ${name} (${r.status})`);
    }
    repos = repos.filter((r) => {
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
        if (state.heads[key] === br.commit.sha) { report.skipped++; return; }

        const commit = await gh(`/repos/${full}/git/commits/${br.commit.sha}`);
        if (commit.status !== 200) throw new Error(`Could not read commit ${br.commit.sha} (${commit.status})`);
        const treeSha = commit.data.tree.sha;

        let resultPromise = treeCache.get(treeSha);
        if (!resultPromise) {
          resultPromise = (async () => {
            const tree = await gh(`/repos/${full}/git/trees/${treeSha}?recursive=1`);
            if (tree.status !== 200 || !Array.isArray(tree.data?.tree)) {
              throw new Error(`Could not read tree ${treeSha} (${tree.status})`);
            }
            const result = await analyzeEntries(tree.data.tree, fetchText, state.clean);
            if (tree.data.truncated) {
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

        if (!res.findings.length) { state.heads[key] = br.commit.sha; return; }

        for (const f of res.findings) report.findings.push({ repo: full, branch: br.name, ...f });
        const high = res.findings.some((f) => f.severity === 'high');
        console.log(`${full}@${br.name}: ${res.findings.length} finding(s)${high ? ' [HIGH]' : ''}`);
        for (const finding of res.findings.filter((item) => item.kind.startsWith('decoded-'))) {
          console.log(`  -> ${finding.path}: ${finding.detail}`);
        }

        if (!high && !res.fixes.length && !res.incomplete) { state.heads[key] = br.commit.sha; return; }
        if (!res.fixes.length) return;
        if (!canFix) { report.actions.push({ repo: full, branch: br.name, result: 'report only (mode or permissions)' }); return; }

        try {
          const commitSha = await commitFixes(full, br.commit.sha, treeSha, res.fixes);
          let result;
          if ((MODE === 'fix' || MODE === 'fix-all') && !br.protected) {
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
      });
    });
  } catch (e) {
    report.incomplete = true;
    const message = e instanceof Error ? e.message : String(e);
    const logPath = saveErrorLog(e, phase);
    report.errors.push({ phase, message, logPath });
    report.incompleteReasons.push(`${phase}: ${message}`);
    console.error(`GitSentinel error during ${phase}: ${message}. Details: ${logPath}`);
  } finally {
    saveState(state);
  }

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
  fs.writeFileSync('report.json', JSON.stringify(report, null, 2));
  saveTextReport(report);

  const statusHeading = report.incomplete
    ? '⚠️ scan incomplete'
    : report.unresolvedHigh
      ? '🚨 unresolved findings'
      : high.length
        ? '✅ findings remediated'
        : '✅ clean';
  const md = [
    `## GitSentinel: ${statusHeading}`,
    `Mode \`${MODE}\` · ${report.repos} repos · ${report.branches} branches (${report.skipped} unchanged)`,
    `High findings: ${high.length} · fixed in place: ${report.resolvedHigh} · unresolved: ${report.unresolvedHigh}`,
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
  if (report.unresolvedHigh) failureReasons.push(`${report.unresolvedHigh} high-severity finding(s) remain unresolved`);
  if (report.incomplete) {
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
