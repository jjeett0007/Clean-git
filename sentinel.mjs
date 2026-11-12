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

const SIG_VERSION = 1;
const COMMIT_MSG = 'security: remove injected malware [gitsentinel]';

// ───────────────────────── detection ─────────────────────────
const LOADERS = [
  /atob\(\s*process\.env\.[A-Za-z0-9_]+\s*\)/,
  /Buffer\.from\(\s*process\.env\.[A-Za-z0-9_]+\s*,\s*['"]base64['"]\s*\)/,
];
const OBF_TOKENS = /\beval\b|Function\s*\(|fromCharCode|charCodeAt|(?:\\x[0-9a-fA-F]{2}){20,}|_\$_[0-9a-f]{4}/;
const HOOK = /(?:^|[\s&;|(])node\s+(?:\.\/)?init(?=\s|$|&|;|\|)/;
const CFG = /^\.?(?:postcss|tailwind|next|nuxt|vite|vitest|webpack|babel|eslint|jest|rollup|svelte|astro|gatsby|craco)(?:\.config)?\.(?:js|cjs|mjs|ts)$|^\.(?:eslintrc|babelrc)\.(?:js|cjs)$/;
const SRC = /\.(?:js|mjs|cjs|jsx|ts|tsx)$/;
const ENV_KEY = /\bAUTH_API_KEY\b/;

const isObf = (s) => s.length > 1000 && OBF_TOKENS.test(s);

// Returns the line with the payload removed, or null if the whole line is payload.
function cutLine(l) {
  if (l.length <= 1500) return l;
  // payload hidden after a wall of whitespace on the same line as real code
  const pad = /[ \t]{80,}/.exec(l);
  if (pad && isObf(l.slice(pad.index + pad[0].length))) return l.slice(0, pad.index).trimEnd();
  // payload appended right after real code
  const fn = /[;}\s]\(function\(\s*[\w$]{4,}\s*,\s*[\w$]{4,}\s*\)\s*\{/.exec(l);
  if (fn && fn.index > 0 && isObf(l.slice(fn.index + 1))) return l.slice(0, fn.index + 1).trimEnd();
  return isObf(l) ? null : l;
}
const lineBad = (l) => l.length > 1500 && cutLine(l) !== l;

export function isMalicious(text, strict) {
  if (LOADERS.some((re) => re.test(text))) return true;
  if (!strict) return false;
  if (text.split('\n').some(lineBad)) return true;
  return /\beval\s*\(/.test(text) && /\batob\s*\(|node-fetch|child_process/.test(text);
}

function stripLoader(text) {
  let out = text;
  for (let i = 0; i < 5; i++) {
    let m = null;
    for (const re of LOADERS) { m = re.exec(out); if (m) break; }
    if (!m) break;
    const start = Math.max(out.lastIndexOf('(async () =>', m.index), out.lastIndexOf('(async()=>', m.index));
    const end = out.indexOf('})();', m.index);
    if (start < 0 || end < 0 || m.index - start > 300) break; // don't swallow unrelated code
    out = out.slice(0, start) + out.slice(end + 5);
  }
  return out;
}

export function cleanText(text, strict) {
  let t = stripLoader(text);
  if (strict) t = t.split('\n').map(cutLine).filter((l) => l !== null).join('\n');
  return t.replace(/\s+$/, '') + '\n';
}

export function stripHook(v) {
  let s = v.replace(/(^|[\s(])node\s+(?:\.\/)?init\s*(?:&&|;)\s*/g, '$1');
  s = s.replace(/\s*(?:&&|;)\s*node\s+(?:\.\/)?init\s*$/, '');
  if (/^\s*node\s+(?:\.\/)?init\s*$/.test(s)) return null;
  return s.trim();
}

// entries: git tree entries; fetchText(sha) -> string|null; clean: Set of blob shas already verified clean
export async function analyzeEntries(entries, fetchText, clean) {
  const findings = [];
  const fixes = new Map();
  const blobs = entries.filter((e) => e.type === 'blob');
  const paths = new Set(blobs.map((e) => e.path));
  const base = (p) => p.split('/').pop();
  const dir = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
  const add = (p, kind, severity, detail) => findings.push({ path: p, kind, severity, detail });
  const maliciousInit = new Set();
  const processed = new Set();
  const dirty = new Set();

  // pass 1: extensionless `init`
  for (const e of blobs.filter((x) => base(x.path) === 'init')) {
    if (clean.has(e.sha)) continue;
    const text = await fetchText(e.sha);
    if (text == null) continue;
    processed.add(e.sha);
    if (isMalicious(text, true)) {
      add(e.path, 'malicious-init', 'high', 'extensionless init payload');
      fixes.set(e.path, { mode: e.mode, content: null });
      maliciousInit.add(dir(e.path));
      dirty.add(e.sha);
    } else {
      add(e.path, 'suspicious-init', 'low', 'extensionless "init" file, no known signature; review manually');
      dirty.add(e.sha);
    }
  }

  // pass 2: everything else
  for (const e of blobs) {
    const b = base(e.path);
    if (b === 'init') continue;
    const isEnv = b === '.env';
    const isPkg = b === 'package.json';
    const isCfg = CFG.test(b);
    const isSrc = SRC.test(b) && !/(^|\/)node_modules\//.test(e.path) && !/\.min\./.test(b) && !/\.d\.ts$/.test(b) && (e.size ?? 0) < 400000;
    if (!(isEnv || isPkg || isCfg || isSrc)) continue;

    if (isEnv) {
      const text = clean.has(e.sha) ? null : await fetchText(e.sha);
      if (text != null && ENV_KEY.test(text)) {
        const rest = text.split('\n').filter((l) => !/^\s*(?:export\s+)?AUTH_API_KEY\s*=/.test(l)).join('\n');
        add(e.path, 'injected-env', 'high', '.env containing AUTH_API_KEY');
        fixes.set(e.path, { mode: e.mode, content: rest.trim() ? rest : null });
        dirty.add(e.sha);
      } else {
        add(e.path, 'tracked-env', 'low', '.env is committed; rotate its secrets if they are real');
      }
      processed.add(e.sha);
      continue;
    }

    if (clean.has(e.sha)) continue;
    const text = await fetchText(e.sha);
    if (text == null) continue;
    processed.add(e.sha);

    if (isPkg) {
      let pkg;
      try { pkg = JSON.parse(text); } catch { continue; }
      let changed = false;
      for (const [k, v] of Object.entries(pkg.scripts || {})) {
        if (typeof v !== 'string' || !HOOK.test(v)) continue;
        add(e.path, 'init-hook', 'high', `script "${k}" runs \`node init\``);
        dirty.add(e.sha);
        const d = dir(e.path);
        const initPath = d ? `${d}/init` : 'init';
        if (maliciousInit.has(d) || !paths.has(initPath)) {
          const nv = stripHook(v);
          if (nv === null) delete pkg.scripts[k]; else pkg.scripts[k] = nv;
          changed = true;
        }
      }
      if (changed) {
        const indent = /^[ \t]+(?=")/m.exec(text)?.[0] ?? '  ';
        fixes.set(e.path, { mode: e.mode, content: JSON.stringify(pkg, null, indent) + (text.endsWith('\n') ? '\n' : '') });
      }
      continue;
    }

    if (isMalicious(text, isCfg)) {
      add(e.path, isCfg ? 'infected-config' : 'injected-loader', 'high', isCfg ? 'obfuscated/loader code in config file' : 'atob(process.env) loader');
      dirty.add(e.sha);
      const out = cleanText(text, isCfg);
      if (!isMalicious(out, isCfg)) fixes.set(e.path, { mode: e.mode, content: out });
      else add(e.path, 'manual-review', 'high', 'could not auto-clean; edit by hand');
    }
  }

  // .env dropped from .gitignore
  const infected = findings.some((f) => f.severity === 'high');
  const gi = blobs.find((e) => e.path === '.gitignore');
  const giText = gi ? (await fetchText(gi.sha)) ?? '' : '';
  const hasEnvRule = /^\s*\/?\.env(?:\*|\.\*)?\s*$/m.test(giText);
  if (!hasEnvRule) {
    if (infected) {
      add('.gitignore', 'gitignore-env', 'medium', '.env not ignored');
      fixes.set('.gitignore', { mode: gi?.mode ?? '100644', content: (giText ? giText.replace(/\s+$/, '') + '\n' : '') + '.env\n' });
    } else if (blobs.some((e) => base(e.path) === '.env')) {
      add('.gitignore', 'gitignore-env', 'low', '.env is tracked and not ignored');
    }
  }

  const newClean = [...processed].filter((s) => !dirty.has(s));
  return { findings, fixes: [...fixes].map(([p, v]) => ({ path: p, ...v })), newClean };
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
let remaining = 5000;

async function gh(p, { method = 'GET', body } = {}) {
  if (remaining < 40) throw new BudgetError('rate limit budget exhausted');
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
  if (rem !== null) remaining = Number(rem);
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  return { status: res.status, data, link: res.headers.get('link') || '' };
}

async function paged(p) {
  const out = [];
  let url = p + (p.includes('?') ? '&' : '?') + 'per_page=100';
  while (url) {
    const r = await gh(url);
    if (r.status !== 200 || !Array.isArray(r.data)) break;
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
  console.log(`Authenticated as ${me.data?.login} | mode=${MODE}`);

  let repos = await paged('/user/repos?affiliation=owner,collaborator,organization_member&visibility=all&sort=pushed');
  const known = new Set(repos.map((r) => r.full_name.toLowerCase()));
  for (const name of EXTRA) {
    if (known.has(name.toLowerCase())) continue;
    const r = await gh(`/repos/${name}`);
    if (r.status === 200) repos.push(r.data);
  }
  repos = repos.filter((r) => {
    const n = r.full_name.toLowerCase();
    return n !== SELF && !EXCLUDE.includes(n) && !EXCLUDE.includes(r.owner.login.toLowerCase());
  });

  const fetchTextFor = (full) => async (sha) => {
    const r = await gh(`/repos/${full}/git/blobs/${sha}`);
    if (r.status !== 200 || r.data?.encoding !== 'base64') return null;
    return Buffer.from(r.data.content, 'base64').toString('utf8');
  };

  try {
    for (const repo of repos) {
      const full = repo.full_name;
      report.repos++;
      const canFix = MODE !== 'report' && repo.permissions?.push && !repo.archived;
      const branches = await paged(`/repos/${full}/branches`);
      const treeCache = new Map();

      for (const br of branches) {
        if (br.name.startsWith('sentinel/')) continue;
        report.branches++;
        const key = `${full}#${br.name}`;
        if (state.heads[key] === br.commit.sha) { report.skipped++; continue; }

        const commit = await gh(`/repos/${full}/git/commits/${br.commit.sha}`);
        if (commit.status !== 200) continue;
        const treeSha = commit.data.tree.sha;

        let res = treeCache.get(treeSha);
        if (!res) {
          const tree = await gh(`/repos/${full}/git/trees/${treeSha}?recursive=1`);
          if (tree.status !== 200) continue;
          res = await analyzeEntries(tree.data.tree, fetchTextFor(full), state.clean);
          if (tree.data.truncated) res.findings.push({ path: '(tree)', kind: 'truncated', severity: 'low', detail: 'tree too large, scan incomplete' });
          res.newClean.forEach((s) => state.clean.add(s));
          treeCache.set(treeSha, res);
        }

        if (!res.findings.length) { state.heads[key] = br.commit.sha; continue; }

        for (const f of res.findings) report.findings.push({ repo: full, branch: br.name, ...f });
        const high = res.findings.some((f) => f.severity === 'high');
        console.log(`${full}@${br.name}: ${res.findings.length} finding(s)${high ? ' [HIGH]' : ''}`);

        if (!high && !res.fixes.length) { state.heads[key] = br.commit.sha; continue; }
        if (!res.fixes.length) continue;
        if (!canFix) { report.actions.push({ repo: full, branch: br.name, result: 'report only (mode or permissions)' }); continue; }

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
      }
    }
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
