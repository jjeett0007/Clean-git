import fs from 'node:fs';
import path from 'node:path';

/** Stores branch-head and clean-blob caches for the current scan. */
export class ScanStateStore {
  constructor(filePath, version) {
    this.filePath = filePath;
    this.version = version;
  }

  load() {
    let contents;
    try {
      contents = fs.readFileSync(this.filePath, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return { heads: {}, clean: new Set() };
      throw new Error(`Could not read scan state ${this.filePath}: ${error.message}`);
    }

    let state;
    try {
      state = JSON.parse(contents);
    } catch (error) {
      throw new Error(`Invalid scan state ${this.filePath}: ${error.message}`);
    }
    if (state.version === this.version) {
      return { heads: state.heads || {}, clean: new Set(state.clean || []) };
    }
    return { heads: {}, clean: new Set() };
  }

  save(state) {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const clean = [...state.clean].slice(-150000);
    fs.writeFileSync(this.filePath, JSON.stringify({
      version: this.version,
      heads: state.heads,
      clean,
    }));
  }

  clear() {
    fs.rmSync(path.dirname(this.filePath), { recursive: true, force: true });
  }
}
