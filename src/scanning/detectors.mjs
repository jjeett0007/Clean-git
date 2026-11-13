const LOADERS = [
  /atob\(\s*process\.env\.[A-Za-z0-9_]+\s*\)/,
  /Buffer\.from\(\s*process\.env\.[A-Za-z0-9_]+\s*,\s*['"]base64['"]\s*\)/,
];

const ROTATING_ARRAY = /while\s*\(\s*!!\s*\[\s*\]\s*\)\s*\{[\s\S]{0,60000}?\[\s*['"]push['"]\s*\]\s*\([\s\S]{0,300}?\[\s*['"]shift['"]\s*\]\s*\(/;
const OBFUSCATED_TOKENS = /\beval\b|Function\s*\(|fromCharCode|charCodeAt|(?:\\x[0-9a-fA-F]{2}){20,}|_\$_[0-9a-f]{4}/;
const LONG_LINE_KEYWORDS = /\b(?:function|return|var|let|const|new|class|async|await|import|export|eval|require|while|try|catch)\b/;
const INVISIBLE_UNICODE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/u;

const countMatches = (text, pattern) => text.match(pattern)?.length ?? 0;

export function findKnownLoader(text) {
  return LOADERS.some((pattern) => pattern.test(text));
}

export function findObfuscatedStager(text) {
  if (text.length < 1000) return null;

  const rotatingArray = ROTATING_ARRAY.exec(text);
  if (
    !rotatingArray
    || countMatches(text, /\b0x[0-9a-f]{2,}\b/gi) < 6
    || countMatches(text, /\bparse(?:Int|Float)\s*\(/g) < 4
    || countMatches(text, /\bMath\s*(?:\.|\[\s*['"])(?:floor|ceil|trunc|max)/g) < 3
  ) {
    return null;
  }

  const wrapperStart = text.lastIndexOf('(function', rotatingArray.index);
  if (wrapperStart < 0 || rotatingArray.index - wrapperStart > 10000) {
    return { kind: 'rotating-array-obfuscator', start: rotatingArray.index, safeBoundary: false };
  }

  const windowStart = Math.max(0, wrapperStart - 512);
  const prefix = text.slice(windowStart, wrapperStart);
  const marker = /\b(?:var|let|const)\s+[$\w]+\s*=\s*(['"])(?:\\.|[^\\])*?\1\s*;\s*$/.exec(prefix);
  const start = marker ? windowStart + marker.index : wrapperStart;
  const lineStart = text.lastIndexOf('\n', start - 1) + 1;
  const beforeOnLine = text.slice(lineStart, start);
  const paddingStart = /[ \t]{80,}$/.exec(beforeOnLine);
  const priorCode = paddingStart
    ? beforeOnLine.slice(0, paddingStart.index).trimEnd()
    : beforeOnLine.trimEnd();
  const separated = /^[ \t]*$/.test(beforeOnLine)
    || (paddingStart && /[;}]\s*$/.test(priorCode));

  return {
    kind: 'rotating-array-obfuscator',
    start,
    safeBoundary: start > 0 && Boolean(separated) && Boolean(text.slice(0, start).trim()),
  };
}

export function inspectSourceAnomalies(text) {
  const anomalies = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (/[ \t]{50,}\S/.test(line)) anomalies.add('50+ whitespace characters before code');
    if (line.length > 2500 && LONG_LINE_KEYWORDS.test(line)) anomalies.add('line longer than 2500 characters contains JavaScript keywords');
  }
  if (INVISIBLE_UNICODE.test(text)) anomalies.add('invisible or bidirectional Unicode control character');
  return [...anomalies];
}

export function inspectMalware(text, strict = false) {
  if (findKnownLoader(text)) return { kind: 'injected-loader' };
  if (!strict) return null;

  const stager = findObfuscatedStager(text);
  if (stager) return stager;
  if (text.split('\n').some(isObfuscatedLine)) return { kind: 'obfuscated-line' };
  const anomalies = inspectSourceAnomalies(text);
  if (anomalies.length) return { kind: 'source-anomaly', anomalies, severity: 'medium' };
  if (/\beval\s*\(/.test(text) && /\batob\s*\(|node-fetch|child_process/.test(text)) {
    return { kind: 'dynamic-loader' };
  }
  return null;
}

function isObfuscatedLine(line) {
  return line.length > 1500 && OBFUSCATED_TOKENS.test(line);
}

export function isMalicious(text, strict = false) {
  return inspectMalware(text, strict) !== null;
}
