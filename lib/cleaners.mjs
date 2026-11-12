import { findObfuscatedStager } from './detectors.mjs';

const LOADERS = [
  /atob\(\s*process\.env\.[A-Za-z0-9_]+\s*\)/,
  /Buffer\.from\(\s*process\.env\.[A-Za-z0-9_]+\s*,\s*['"]base64['"]\s*\)/,
];

function isObfuscated(line) {
  return line.length > 1000
    && /\beval\b|Function\s*\(|fromCharCode|charCodeAt|(?:\\x[0-9a-fA-F]{2}){20,}|_\$_[0-9a-f]{4}/.test(line);
}

function cutLine(line) {
  if (line.length <= 1500) return line;
  const padding = /[ \t]{80,}/.exec(line);
  if (padding && isObfuscated(line.slice(padding.index + padding[0].length))) {
    return line.slice(0, padding.index).trimEnd();
  }
  const functionStart = /[;}\s]\(function\(\s*[\w$]{4,}\s*,\s*[\w$]{4,}\s*\)\s*\{/.exec(line);
  if (functionStart && functionStart.index > 0 && isObfuscated(line.slice(functionStart.index + 1))) {
    return line.slice(0, functionStart.index + 1).trimEnd();
  }
  return line;
}

export function stripLoader(text) {
  let output = text;
  for (let attempt = 0; attempt < 5; attempt++) {
    let match = null;
    for (const pattern of LOADERS) {
      match = pattern.exec(output);
      if (match) break;
    }
    if (!match) break;

    const start = Math.max(output.lastIndexOf('(async () =>', match.index), output.lastIndexOf('(async()=>', match.index));
    const end = output.indexOf('})();', match.index);
    if (start < 0 || end < 0 || match.index - start > 300) break;
    output = output.slice(0, start) + output.slice(end + 5);
  }
  return output;
}

export function stripPackageHook(value) {
  let output = value.replace(/(^|[\s(])node\s+(?:\.\/)?init\s*(?:&&|;)\s*/g, '$1');
  output = output.replace(/\s*(?:&&|;)\s*node\s+(?:\.\/)?init\s*$/, '');
  if (/^\s*node\s+(?:\.\/)?init\s*$/.test(output)) return null;
  return output.trim();
}

export function cleanInjectedFile(text, strict = false) {
  let output = stripLoader(text);
  const stager = findObfuscatedStager(output);
  if (stager) {
    if (!stager.safeBoundary) return null;
    output = `${output.slice(0, stager.start).trimEnd()}\n`;
  } else if (strict) {
    output = output.split('\n').map(cutLine).join('\n');
  }
  return output.replace(/\s+$/, '') + '\n';
}
