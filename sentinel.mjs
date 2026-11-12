#!/usr/bin/env node
// GitSentinel (Actions edition)
// Scans every repo/branch your PAT can see for the PolinRider-style injection:
//  - extensionless `init` payload + `node init` hooks in package.json
//  - injected `.env` (AUTH_API_KEY) and `.env` dropped from .gitignore
//  - atob(process.env.X) + eval loader, obfuscated blobs in *.config.js files
// Modes (SENTINEL_MODE): report (default, read-only) | pr (fix via PR) | fix (commit direct, PR if protected)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SIG_VERSION, analyzeEntries } from './lib/scanner.mjs';
import { createLimiter, mapLimit } from './lib/parallel.mjs';

const COMMIT_MSG = 'security: remove injected malware [gitsentinel]';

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
    for (const a of report.actions) lines.push(`- ${a.repo}@${a.branch}: ${a.result}`);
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

// ───────────────────────── GitHub API ─────────────────────────
class BudgetError extends Error {}
const TOKEN = process.env.SENTINEL_PAT;
const MODE = (process.env.SENTINEL_MODE || 'report').toLowerCase();
const SELF = (process.env.GITHUB_REPOSITORY || '').toLowerCase();
const EXCLUDE = (process.env.SENTINEL_EXCLUDE || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const EXTRA = (process.env.SENTINEL_EXTRA_REPOS || '').split(',').map((s) => s.trim()).filter(Boolean);
const STATE_PATH = '.sentinel-state/state.json';
const CONCURRENCY = Math.max(1, Math.min(16, Number.parseInt(process.env.SENTINEL_CONCURRENCY || '4', 10) || 4));
const apiLimit = createLimiter(8);
let remaining = 5000;
let requestsInFlight = 0;

async function gh(p, { method = 'GET', body } = {}) {
  return apiLimit(async () => {
    if (remaining - requestsInFlight < 40) throw new BudgetError('rate limit budget exhausted');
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
        throw new BudgetError('GitHub API rate limit exhausted');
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
  if (!TOKEN) { console.error('SENTINEL_PAT is not set'); process.exit(2); }
  const state = loadState();
  const report = { startedAt: new Date().toISOString(), mode: MODE, repos: 0, branches: 0, skipped: 0, incomplete: false, findings: [], actions: [] };

  const me = await gh('/user');
  if (me.status !== 200) throw new Error(`GitHub authentication failed (${me.status})`);
  console.log(`Authenticated as ${me.data?.login} | mode=${MODE}`);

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

  const fetchTextFor = (full) => async (sha) => {
    const r = await gh(`/repos/${full}/git/blobs/${sha}`);
    if (r.status !== 200 || r.data?.encoding !== 'base64') {
      throw new Error(`Could not read blob ${sha} from ${full} (${r.status})`);
    }
    return Buffer.from(r.data.content, 'base64').toString('utf8');
  };

  try {
    await mapLimit(repos, CONCURRENCY, async (repo) => {
      const full = repo.full_name;
      report.repos++;
      const canFix = MODE !== 'report' && repo.permissions?.push && !repo.archived;
      const branches = await paged(`/repos/${full}/branches`);
      const treeCache = new Map();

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
            const result = await analyzeEntries(tree.data.tree, fetchTextFor(full), state.clean);
            if (tree.data.truncated) {
              result.findings.push({ path: '(tree)', kind: 'truncated', severity: 'low', detail: 'tree too large, scan incomplete' });
              result.incomplete = true;
            }
            result.newClean.forEach((sha) => state.clean.add(sha));
            return result;
          })();
          treeCache.set(treeSha, resultPromise);
        }
        const res = await resultPromise;
        if (res.incomplete) report.incomplete = true;

        if (!res.findings.length) { state.heads[key] = br.commit.sha; return; }

        for (const f of res.findings) report.findings.push({ repo: full, branch: br.name, ...f });
        const high = res.findings.some((f) => f.severity === 'high');
        console.log(`${full}@${br.name}: ${res.findings.length} finding(s)${high ? ' [HIGH]' : ''}`);

        if (!high && !res.fixes.length && !res.incomplete) { state.heads[key] = br.commit.sha; return; }
        if (!res.fixes.length) return;
        if (!canFix) { report.actions.push({ repo: full, branch: br.name, result: 'report only (mode or permissions)' }); return; }

        try {
          const commitSha = await commitFixes(full, br.commit.sha, treeSha, res.fixes);
          let result;
          if (MODE === 'fix' && !br.protected) {
            const u = await gh(`/repos/${full}/git/refs/heads/${encodeURI(br.name)}`, { method: 'PATCH', body: { sha: commitSha, force: false } });
            result = u.status === 200 ? 'fixed in place' : await openFixPR(full, br.name, br.commit.sha, commitSha, res.findings);
            if (u.status === 200) state.heads[key] = commitSha;
          } else {
            result = await openFixPR(full, br.name, br.commit.sha, commitSha, res.findings);
          }
          report.actions.push({ repo: full, branch: br.name, result });
          console.log(`  -> ${result}`);
        } catch (e) {
          if (e instanceof BudgetError) throw e;
          report.actions.push({ repo: full, branch: br.name, result: `fix failed: ${e.message}` });
        }
      });
    });
  } catch (e) {
    if (!(e instanceof BudgetError)) throw e;
    report.incomplete = true;
    console.warn('Stopped early: API budget exhausted. State saved; next run continues.');
  } finally {
    saveState(state);
  }

  report.finishedAt = new Date().toISOString();
  fs.writeFileSync('report.json', JSON.stringify(report, null, 2));
  saveTextReport(report);

  const high = report.findings.filter((f) => f.severity === 'high');
  const md = [
    `## GitSentinel: ${high.length ? '🚨 infection found' : '✅ clean'}`,
    `Mode \`${MODE}\` · ${report.repos} repos · ${report.branches} branches (${report.skipped} unchanged)${report.incomplete ? ' · **incomplete**' : ''}`,
    '',
    ...(report.findings.length ? ['| Repo | Branch | Path | Kind | Sev |', '|---|---|---|---|---|', ...report.findings.map((f) => `| ${f.repo} | ${f.branch} | \`${f.path}\` | ${f.kind} | ${f.severity} |`)] : []),
    '',
    ...report.actions.map((a) => `- ${a.repo}@${a.branch}: ${a.result}`),
  ].join('\n');
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
  console.log(md);

  process.exit(high.length ? 1 : 0); // failed run = email notification
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e); process.exit(2); });
}
