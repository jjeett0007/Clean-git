import { isIP } from 'node:net';
import { inspectMalware } from './detectors.mjs';
import {
  inspectJavaScriptObfuscation,
  inspectOtherLanguageBackdoors,
} from './advanced-detectors.mjs';

const MAX_DEPTH = 10;
const MAX_CANDIDATES = 64;
const MAX_BLOB_BYTES = 262144;
const BASE64_BLOB = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])/g;
const HEX_BLOB = /(?<![A-Za-z0-9])(?:0x)?(?:[a-f0-9]{2}){8,}(?![A-Za-z0-9])/gi;
const LANGUAGE_PATHS = ['payload.py', 'build.rs', 'payload.sh', 'payload.ps1', 'payload.bat'];

function decodeBase64(value) {
  if (value.length > MAX_BLOB_BYTES * 2 || value.length % 4 === 1) return null;
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const bytes = Buffer.from(normalized, 'base64');
  if (bytes.length > MAX_BLOB_BYTES) return null;
  if (bytes.toString('base64').replace(/=+$/, '') !== normalized.replace(/=+$/, '')) return null;
  return decodeText(bytes);
}

function decodeHex(value) {
  const hex = value.replace(/^0x/i, '');
  if (hex.length > MAX_BLOB_BYTES * 2 || hex.length % 2 !== 0) return null;
  return decodeText(Buffer.from(hex, 'hex'));
}

function decodeText(bytes) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (!text.trim() || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) return null;
    return text;
  } catch {
    return null;
  }
}

function extractBlobs(text) {
  const blobs = [];
  for (const match of text.matchAll(BASE64_BLOB)) {
    blobs.push({ encoding: 'base64', value: match[0] });
    if (blobs.length >= MAX_CANDIDATES) return blobs;
  }
  for (const match of text.matchAll(HEX_BLOB)) {
    blobs.push({ encoding: 'hex', value: match[0] });
    if (blobs.length >= MAX_CANDIDATES) return blobs;
  }
  return blobs;
}

function extractIndicators(text) {
  const urls = new Set();
  const ips = new Set();
  for (const match of text.matchAll(/\b[a-z][a-z\d+.-]{0,20}:\/\/[^\s"'<>\\]+/gi)) {
    urls.add(match[0].replace(/[),.;!?]+$/, ''));
  }
  for (const match of text.matchAll(/(?<![0-9A-Za-z])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z])/g)) {
    if (isIP(match[0]) === 4) ips.add(match[0]);
  }
  for (const match of text.matchAll(/(?<![0-9A-Za-z])[a-f0-9:]{3,}(?![0-9A-Za-z])/gi)) {
    if (match[0].includes(':') && isIP(match[0]) === 6) ips.add(match[0]);
  }
  return { urls: [...urls], ips: [...ips] };
}

function inspectDecodedText(text) {
  const detections = [];
  const malware = inspectMalware(text, true);
  if (malware) detections.push(malware.kind);
  detections.push(...inspectJavaScriptObfuscation(text).map((finding) => finding.kind));
  for (const filePath of LANGUAGE_PATHS) {
    detections.push(...inspectOtherLanguageBackdoors(text, filePath).map((finding) => finding.kind));
  }
  return [...new Set(detections)];
}

export async function inspectRecursiveEncodedContent(text, { maxDepth = 3 } = {}) {
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DEPTH) {
    throw new RangeError(`maxDepth must be an integer from 0 to ${MAX_DEPTH}`);
  }

  const layers = [];
  const queue = [{ text, depth: 0 }];
  const seen = new Set([text]);

  while (queue.length && layers.length < MAX_CANDIDATES) {
    const current = queue.shift();
    if (current.depth >= maxDepth) continue;

    for (const blob of extractBlobs(current.text)) {
      if (layers.length >= MAX_CANDIDATES) break;
      await Promise.resolve();
      const decoded = blob.encoding === 'base64'
        ? decodeBase64(blob.value)
        : decodeHex(blob.value);
      if (!decoded || seen.has(decoded)) continue;

      seen.add(decoded);
      const depth = current.depth + 1;
      const indicators = extractIndicators(decoded);
      const detections = inspectDecodedText(decoded);
      layers.push({
        encoding: blob.encoding,
        depth,
        detections,
        urls: indicators.urls,
        ips: indicators.ips,
      });
      queue.push({ text: decoded, depth });
    }
  }

  return layers;
}

export { MAX_DEPTH as MAX_DECODE_DEPTH };
