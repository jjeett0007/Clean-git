const IDENTIFIER = /[$A-Z_a-z][$\w]*/g;
const RANDOM_IDENTIFIER = /[$_]/;

function addFinding(findings, kind, detail) {
  if (!findings.some((finding) => finding.kind === kind)) {
    findings.push({ kind, severity: 'medium', detail });
  }
}

export function identifierRandomnessScore(identifier) {
  if (!identifier.length) return 0;
  const counts = new Map();
  for (const character of identifier) {
    counts.set(character, (counts.get(character) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / identifier.length;
    entropy -= probability * Math.log2(probability);
  }
  const maximumEntropy = Math.log2(Math.min(identifier.length, 64));
  return maximumEntropy ? Math.min(1, entropy / maximumEntropy) : 0;
}

export function inspectJavaScriptObfuscation(text) {
  const findings = [];
  if (/\b_0x[0-9a-f]+\b/i.test(text)) {
    addFinding(findings, 'obfuscated-identifier', 'hexadecimal _0x-prefixed identifiers');
  }
  if (/!\s*!\s*\[\s*\]/.test(text)) {
    addFinding(findings, 'obfuscation-boolean-idiom', 'repeated negation of an empty array');
  }
  if (/(?:\\x[0-9a-f]{2}){8,}/i.test(text)) {
    addFinding(findings, 'dense-hex-escapes', 'long run of hexadecimal string escapes');
  }

  const charCodeCalls = [...text.matchAll(/String\s*(?:\.\s*fromCharCode|\[\s*['"]fromCharCode['"]\s*\])\s*\(([^)]*)\)/g)];
  if (
    charCodeCalls.length >= 2
    || charCodeCalls.some((match) => match[1].split(',').length >= 4)
  ) {
    addFinding(findings, 'charcode-decoder', 'chained or multi-byte String.fromCharCode decoding');
  }
  if (/\b(?:spin|splitLane)\s*\(/i.test(text)) {
    addFinding(findings, 'obfuscator-helper', 'spin or splitLane helper function');
  }
  if (
    /\^\s*(?:0x[0-9a-f]+|\d+|[$\w]+(?:\s*\[[^\]]+\])?)/i.test(text)
    && /\b(?:charCodeAt|fromCharCode|Uint8Array|DataView)\b/.test(text)
  ) {
    addFinding(findings, 'xor-byte-decoder', 'XOR combined with byte or character-code operations');
  }

  const identifiers = text.match(IDENTIFIER) ?? [];
  const suspiciousIdentifiers = identifiers.filter((identifier) => (
    identifier.length >= 8
    && RANDOM_IDENTIFIER.test(identifier)
    && /\d/.test(identifier)
    && /[a-z]/.test(identifier)
    && /[A-Z]/.test(identifier)
  ));
  const randomnessScore = suspiciousIdentifiers.length
    ? suspiciousIdentifiers.reduce((sum, identifier) => sum + identifierRandomnessScore(identifier), 0)
      / suspiciousIdentifiers.length
    : 0;
  const identifierDensity = identifiers.length
    ? suspiciousIdentifiers.length / identifiers.length
    : 0;
  if (suspiciousIdentifiers.length >= 3 && identifierDensity >= 0.08 && randomnessScore >= 0.65) {
    addFinding(
      findings,
      'random-identifier-density',
      `${suspiciousIdentifiers.length}/${identifiers.length} identifiers look random (score ${randomnessScore.toFixed(2)})`,
    );
  }

  const sinks = [];
  if (/\beval\s*\(/.test(text)) sinks.push('eval');
  if (/\bnew\s+Function\s*\(/.test(text)) sinks.push('new Function');
  if (/\bFunction\s*\(/.test(text) && !sinks.includes('new Function')) sinks.push('Function');
  if (/\[\s*['"](?:eval|Function)['"]\s*\]/.test(text)) sinks.push('computed eval/Function lookup');
  if (/\b(?:globalThis|window|self|global|this)\s*(?:\.\s*Function|\[\s*['"]Function['"]\s*\])/.test(text)) {
    sinks.push('global Function lookup');
  }
  if (/(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor|\bconstructor)\s*(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor)/.test(text)) {
    sinks.push('constructor["constructor"]');
  }
  if (sinks.length) {
    addFinding(findings, 'dynamic-execution-sink', `dynamic execution sink: ${[...new Set(sinks)].join(', ')}`);
  }

  const decodedVariables = new Set();
  const decodedAssignment = /\b(?:const|let|var)\s+([$A-Z_a-z][$\w]*)\s*=\s*[^;\n]{0,300}\b(?:atob|btoa|fromCharCode|decodeURIComponent|unescape|TextDecoder|Buffer\.from)\b/g;
  for (const match of text.matchAll(decodedAssignment)) decodedVariables.add(match[1]);
  const sinkArguments = [
    ...text.matchAll(/\b(?:eval|Function)\s*\(\s*([$A-Z_a-z][$\w]*)/g),
    ...text.matchAll(/\[\s*['"](?:eval|Function)['"]\s*\]\s*\(\s*([$A-Z_a-z][$\w]*)/g),
    ...text.matchAll(/(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor|\bconstructor)\s*(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor)\s*\(\s*([$A-Z_a-z][$\w]*)/g),
  ];
  const directDecodedSink = /\b(?:eval|Function)\s*\(\s*(?:atob|decodeURIComponent|unescape|String\s*\.\s*fromCharCode|Buffer\s*\.\s*from)\s*\(/.test(text)
    || /\[\s*['"](?:eval|Function)['"]\s*\]\s*\(\s*(?:atob|decodeURIComponent|unescape|String\s*\.\s*fromCharCode|Buffer\s*\.\s*from)\s*\(/.test(text)
    || /(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor|\bconstructor)\s*(?:\[\s*['"]constructor['"]\s*\]|\.\s*constructor)\s*\(\s*(?:atob|decodeURIComponent|unescape|String\s*\.\s*fromCharCode|Buffer\s*\.\s*from)\s*\(/.test(text);
  if (directDecodedSink || sinkArguments.some((match) => decodedVariables.has(match[1]))) {
    addFinding(findings, 'decoded-data-to-execution', 'decoded data flows into a dynamic execution sink');
  }

  return findings;
}

export function inspectOtherLanguageBackdoors(text, filePath) {
  const findings = [];
  const base = filePath.split('/').pop().toLowerCase();
  const extension = base.includes('.') ? base.slice(base.lastIndexOf('.')) : '';
  const add = (kind, detail) => addFinding(findings, kind, detail);

  if (extension === '.py') {
    if (/\bexec\s*\([\s\S]{0,300}\b(?:base64\s*\.\s*b64decode|b64decode)\s*\(/i.test(text)) {
      add('python-base64-exec', 'Python exec uses base64-decoded content');
    }
    if (/\b(?:exec|eval)\s*\(\s*marshal\s*\.\s*loads\s*\(/i.test(text) || /\bmarshal\s*\.\s*loads\s*\(/i.test(text)) {
      add('python-marshal-payload', 'Python marshal.loads payload');
    }
    if (/\b(?:exec|eval)\s*\(\s*compile\s*\(/i.test(text)) {
      add('python-compiled-execution', 'Python compile output is executed dynamically');
    }
  }

  if (base === 'build.rs' && /\b(?:std\s*::\s*process\s*::\s*)?Command\s*::\s*new\s*\(/.test(text)) {
    add('rust-build-command', 'Rust build.rs launches an external command');
  }

  if (['.sh', '.bash', '.zsh'].includes(extension) && /\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash)\b/i.test(text)) {
    add('shell-download-pipe', 'shell script pipes a curl/wget response into a shell');
  }

  if (extension === '.ps1') {
    if (/(?:^|\s)-(?:encodedcommand|enc)(?:\s|$)/im.test(text)) {
      add('powershell-encoded-command', 'PowerShell encoded-command switch');
    }
    if (
      /\b(?:Invoke-WebRequest|Invoke-RestMethod|DownloadString|Start-BitsTransfer|WebClient)\b/i.test(text)
      && /\b(?:Invoke-Expression|iex)\b/i.test(text)
    ) {
      add('powershell-download-cradle', 'PowerShell downloads content and passes it to an execution sink');
    }
  }

  if (['.bat', '.cmd'].includes(extension)) {
    const downloads = /\b(?:curl|wget|bitsadmin|certutil)\b/i.test(text);
    const executesOrWrites = /\b(?:powershell|mshta|rundll32|regsvr32|start|call)\b/i.test(text)
      || /\bcertutil\b[^\r\n]*\s-decode\b/i.test(text);
    if (downloads && executesOrWrites) {
      add('batch-dropper', 'batch file combines download/decode utilities with execution');
    }
  }

  return findings;
}
