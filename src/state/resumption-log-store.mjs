import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const RESUMPTION_VERSION = 1;

export function loadResumptionLog(logPath, scope, logger = console) {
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
    logger.error(`Ignoring incomplete final event in resumption log ${logPath}`);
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

/** Stores per-scope scan checkpoints so one mode never resumes another. */
export class ResumptionLogStore {
  constructor(root = 'scan-logs/resumptions', logger = console) {
    this.root = root;
    this.logger = logger;
  }

  pathFor(scope) {
    const hash = createHash('sha256').update(JSON.stringify(scope)).digest('hex').slice(0, 20);
    return path.join(this.root, `${hash}.jsonl`);
  }

  load(logPath, scope) {
    return loadResumptionLog(logPath, scope, this.logger);
  }

  append(logPath, event) {
    appendResumptionEvent(logPath, event);
  }

  clearAll() {
    for (const entry of fs.readdirSync(this.root, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.jsonl')) continue;
      fs.rmSync(path.join(this.root, entry.name), { force: true });
    }
  }
}
