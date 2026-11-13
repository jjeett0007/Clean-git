import { inspectMalware } from './detectors.mjs';
import { inspectJavaScriptObfuscation, inspectOtherLanguageBackdoors } from './advanced-detectors.mjs';
import { inspectRecursiveEncodedContent, MAX_DECODE_DEPTH } from './recursive-decoder.mjs';
import { cleanInjectedFile, stripPackageHook } from './cleaners.mjs';
import { mapLimit } from '../shared/parallel.mjs';
import { MAX_FILE_BYTES, SIG_VERSION } from './scan-constants.mjs';

const SRC = /\.(?:js|mjs|cjs|jsx|ts|tsx)$/i;
const OTHER_LANGUAGE = /\.(?:py|sh|bash|zsh|ps1|bat|cmd)$/i;

const EXCLUDED_DIRS = new Set([
  'node_modules', 'dist', 'build', 'coverage', 'vendor', 'out', 'target',
  '.cache', '.expo', '.netlify', '.next', '.nuxt', '.nx', '.open-next',
  '.output', '.parcel-cache', '.serverless', '.turbo', '.vercel', '.vite',
  '.webpack',
]);

const TARGET_FILES = new Set([
  'app.config.ts', 'babel.config.js', 'cesconfig.jsonc', 'eas.json',
  'eslint.config.js', 'global.css', 'google-services.json', 'index.js',
  'metro.config.js', 'nativewind-env.d.ts', 'package.json',
  'prettier.config.js', 'tailwind.config.js', 'tsconfig.json',
  'next.config.js', 'next.config.ts', 'postconfig',
]);

const CONFIG_FILES = new Set([
  'app.config.ts', 'babel.config.js', 'cesconfig.jsonc', 'eslint.config.js',
  'metro.config.js', 'next.config.js', 'next.config.ts', 'postconfig',
  'prettier.config.js', 'tailwind.config.js', 'tsconfig.json',
]);
const ENV_KEY = /\bAUTH_API_KEY\b/;
const HOOK = /(?:^|[\s&;|(])node\s+(?:\.\/)?init(?=\s|$|&|;|\|)/;

function configuredDecodeDepth() {
  const raw = process.env.SENTINEL_DECODE_DEPTH;
  if (raw === undefined || raw === '') return 3;
  const depth = Number(raw);
  if (!Number.isInteger(depth) || depth < 0 || depth > MAX_DECODE_DEPTH) {
    throw new Error(`SENTINEL_DECODE_DEPTH must be an integer from 0 to ${MAX_DECODE_DEPTH}`);
  }
  return depth;
}

function baseName(filePath) {
  return filePath.split('/').pop();
}

function isExcluded(filePath) {
  return filePath.split('/').some((part) => EXCLUDED_DIRS.has(part));
}

function isCandidate(entry) {
  if (isExcluded(entry.path)) return false;
  const base = baseName(entry.path);
  if (base === 'init' || base === '.env' || TARGET_FILES.has(base)) return true;
  return SRC.test(base) || OTHER_LANGUAGE.test(base) || base === 'build.rs';
}

function isKnownCompromisedServiceWorker(entry, text) {
  return baseName(entry.path).toLowerCase() === 'sw.js'
    && /upkoffingr\.com/i.test(text)
    && /\bimportScripts\s*\(/.test(text)
    && /\beval\s*\(/.test(text)
    && /\batob\s*\(/.test(text)
    && /String\s*(?:\.\s*fromCharCode|\[\s*['"]fromCharCode['"]\s*\])\s*\(/i.test(text);
}

function indentOf(text) {
  return /^[ \t]+(?=")/m.exec(text)?.[0] ?? '  ';
}

async function inspectAdditionalContent(text, filePath, javascriptSource, decodeDepth) {
  const [javascriptDetections, languageDetections, decodedLayers] = await Promise.all([
    Promise.resolve().then(() => (javascriptSource ? inspectJavaScriptObfuscation(text) : [])),
    Promise.resolve().then(() => inspectOtherLanguageBackdoors(text, filePath)),
    inspectRecursiveEncodedContent(text, { maxDepth: decodeDepth }),
  ]);
  return { detections: [...javascriptDetections, ...languageDetections], decodedLayers };
}

function recordAdditionalFindings(entry, additional, add, dirty) {
  for (const detection of additional.detections) {
    add(entry.path, detection.kind, detection.severity, detection.detail);
    dirty.add(entry.sha);
  }
  for (const layer of additional.decodedLayers) {
    const details = [
      `${layer.encoding} decoded at depth ${layer.depth}`,
      layer.detections.length ? `patterns: ${layer.detections.join(', ')}` : 'patterns: none',
      ...(layer.urls.length ? [`URLs: ${layer.urls.join(', ')}`] : []),
      ...(layer.ips.length ? [`IPs: ${layer.ips.join(', ')}`] : []),
    ].join('; ');
    const kind = layer.detections.length
      ? 'decoded-payload'
      : layer.urls.length || layer.ips.length
        ? 'decoded-network-indicators'
        : 'decoded-content';
    add(entry.path, kind, layer.detections.length ? 'medium' : 'low', details);
    dirty.add(entry.sha);
  }
}

export async function analyzeEntries(entries, fetchText, clean = new Set()) {
  const decodeDepth = configuredDecodeDepth();
  const findings = [];
  const fixes = new Map();
  const blobs = entries.filter((entry) => entry.type === 'blob');
  const paths = new Set(blobs.map((entry) => entry.path));
  const dirOf = (filePath) => (filePath.includes('/') ? filePath.slice(0, filePath.lastIndexOf('/')) : '');
  const add = (filePath, kind, severity, detail) => findings.push({ path: filePath, kind, severity, detail });
  const maliciousInit = new Set();
  const processed = new Set();
  const dirty = new Set();
  let incomplete = false;
  const incompleteReasons = [];
  const candidates = blobs.filter(isCandidate);

  for (const entry of blobs) {
    if ((entry.size ?? 0) > MAX_FILE_BYTES && !isExcluded(entry.path) && !isCandidate(entry)) {
      add(entry.path, 'file-too-large', 'medium', `not scanned: exceeds ${MAX_FILE_BYTES} bytes`);
    }
  }

  const scanEntries = candidates;
  const fetchable = [...new Map(
    scanEntries
      .filter((entry) => !clean.has(entry.sha) || baseName(entry.path) === '.env')
      .map((entry) => [entry.sha, entry]),
  ).values()];
  const contents = new Map();
  const unavailableLargeBlobs = new Set();
  await mapLimit(fetchable, 8, async (entry) => {
    const text = await fetchText(entry.sha);
    if (text === null) {
      if ((entry.size ?? 0) > MAX_FILE_BYTES) {
        unavailableLargeBlobs.add(entry.sha);
        return;
      }
      throw new Error(`Could not read blob ${entry.sha} (${entry.path})`);
    }
    contents.set(entry.sha, text);
  });
  for (const entry of candidates) {
    if ((entry.size ?? 0) <= MAX_FILE_BYTES || !unavailableLargeBlobs.has(entry.sha)) continue;
    add(
      entry.path,
      'file-too-large',
      'medium',
      `not scanned: exceeds ${MAX_FILE_BYTES} bytes and the GitHub blob API limit`,
    );
    incomplete = true;
    incompleteReasons.push(`${entry.path} exceeds the Git and GitHub API blob limits`);
  }
  const textFor = (entry) => contents.get(entry.sha);
  const readableEntries = scanEntries.filter((entry) => !unavailableLargeBlobs.has(entry.sha));

  for (const entry of readableEntries.filter((candidate) => baseName(candidate.path) === 'init')) {
    if (clean.has(entry.sha)) continue;
    const text = textFor(entry);
    processed.add(entry.sha);
    const additional = await inspectAdditionalContent(text, entry.path, true, decodeDepth);
    recordAdditionalFindings(entry, additional, add, dirty);
    const detection = inspectMalware(text, true);
    if (detection) {
      const severity = detection.severity ?? 'high';
      add(entry.path, severity === 'high' ? 'malicious-init' : 'source-anomaly-init', severity, `extensionless init payload (${detection.kind})`);
      if (severity !== 'high') {
        add(entry.path, 'manual-review', severity, 'init file has source anomalies and was not changed automatically');
        dirty.add(entry.sha);
        continue;
      }
      maliciousInit.add(dirOf(entry.path));
      dirty.add(entry.sha);
      fixes.set(entry.path, { mode: entry.mode, content: null });
    } else {
      add(entry.path, 'suspicious-init', 'low', 'extensionless "init" file, no known signature; review manually');
      dirty.add(entry.sha);
    }
  }

  for (const entry of readableEntries) {
    const base = baseName(entry.path);
    if (base === 'init') continue;
    const isEnv = base === '.env';
    const isPackage = base === 'package.json';

    if (clean.has(entry.sha) && !isEnv) continue;
    const text = textFor(entry);
    processed.add(entry.sha);
    const javascriptSource = SRC.test(base) || base === 'postconfig';
    const additional = await inspectAdditionalContent(text, entry.path, javascriptSource, decodeDepth);
    recordAdditionalFindings(entry, additional, add, dirty);

    if (isEnv) {
      if (ENV_KEY.test(text)) {
        const remainingLines = text.split('\n').filter((line) => !/^\s*(?:export\s+)?AUTH_API_KEY\s*=/.test(line));
        const remaining = remainingLines.join('\n');
        add(entry.path, 'injected-env', 'high', '.env containing AUTH_API_KEY');
        fixes.set(entry.path, { mode: entry.mode, content: remaining.trim() ? remaining : null });
        dirty.add(entry.sha);
      } else {
        add(entry.path, 'tracked-env', 'low', '.env is committed; rotate its secrets if they are real');
      }
      continue;
    }

    if (isPackage) {
      let pkg;
      try {
        pkg = JSON.parse(text);
      } catch {
        add(entry.path, 'invalid-package-json', 'medium', 'package.json could not be parsed; review manually');
        continue;
      }
      let changed = false;
      for (const [scriptName, scriptValue] of Object.entries(pkg.scripts || {})) {
        if (typeof scriptValue !== 'string' || !HOOK.test(scriptValue)) continue;
        add(entry.path, 'init-hook', 'high', `script "${scriptName}" runs \`node init\``);
        dirty.add(entry.sha);
        const initPath = dirOf(entry.path) ? `${dirOf(entry.path)}/init` : 'init';
        if (maliciousInit.has(dirOf(entry.path)) || !paths.has(initPath)) {
          const cleaned = stripPackageHook(scriptValue);
          if (cleaned === null) delete pkg.scripts[scriptName];
          else pkg.scripts[scriptName] = cleaned;
          changed = true;
        }
      }
      if (changed) {
        fixes.set(entry.path, {
          mode: entry.mode,
          content: JSON.stringify(pkg, null, indentOf(text)) + (text.endsWith('\n') ? '\n' : ''),
        });
      }
      continue;
    }

    const source = javascriptSource || TARGET_FILES.has(base);
    const compromisedServiceWorker = isKnownCompromisedServiceWorker(entry, text);
    const detection = compromisedServiceWorker
      ? { kind: 'compromised-service-worker' }
      : inspectMalware(text, source);
    if (!detection) continue;
    const config = CONFIG_FILES.has(base) || /^(?:.*\.)?config\.(?:cjs|mjs|js|ts|tsx|jsx)$/i.test(base);
    const severity = detection.severity ?? 'high';
    const details = compromisedServiceWorker
      ? 'confirmed remote-code loader from upkoffingr.com; fix removes the entire service worker'
      : detection.kind === 'source-anomaly'
        ? detection.anomalies.join('; ')
        : detection.kind === 'rotating-array-obfuscator'
          ? 'obfuscated rotating-array stager'
          : config ? 'obfuscated/loader code in config file' : 'environment-backed loader';
    add(
      entry.path,
      compromisedServiceWorker
        ? 'compromised-service-worker'
        : detection.kind === 'rotating-array-obfuscator'
          ? 'obfuscated-stager'
          : detection.kind === 'source-anomaly'
            ? 'source-anomaly'
            : config ? 'infected-config' : 'injected-loader',
      severity,
      details,
    );
    dirty.add(entry.sha);

    if (compromisedServiceWorker) {
      fixes.set(entry.path, { mode: entry.mode, content: null });
      continue;
    }

    const cleaned = detection.kind === 'source-anomaly' ? null : cleanInjectedFile(text, source);
    if (cleaned !== null && !inspectMalware(cleaned, source)) {
      fixes.set(entry.path, { mode: entry.mode, content: cleaned });
    } else {
      add(entry.path, 'manual-review', severity, 'could not safely isolate the injected code; edit by hand');
    }
  }

  const infected = findings.some((finding) => finding.severity === 'high');
  const gitignore = blobs.find((entry) => entry.path === '.gitignore');
  const gitignoreText = gitignore ? (await fetchText(gitignore.sha)) ?? '' : '';
  const hasEnvRule = /^\s*\/?\.env(?:\*|\.\*)?\s*$/m.test(gitignoreText);
  if (!hasEnvRule) {
    if (infected) {
      add('.gitignore', 'gitignore-env', 'medium', '.env not ignored');
      fixes.set('.gitignore', {
        mode: gitignore?.mode ?? '100644',
        content: `${gitignoreText ? `${gitignoreText.replace(/\s+$/, '')}\n` : ''}.env\n`,
      });
    } else if (blobs.some((entry) => baseName(entry.path) === '.env')) {
      add('.gitignore', 'gitignore-env', 'low', '.env is tracked and not ignored');
    }
  }

  const newClean = [...processed].filter((sha) => !dirty.has(sha));
  return {
    findings,
    fixes: [...fixes].map(([filePath, value]) => ({ path: filePath, ...value })),
    newClean,
    incomplete,
    incompleteReasons,
  };
}

export { MAX_FILE_BYTES, SIG_VERSION };
