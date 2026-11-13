import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const MAX_GIT_OUTPUT_BYTES = 8 * 1024 * 1024;
const MAX_TREE_RECORD_BYTES = 1024 * 1024;

function createRemoteUrl(repository) {
  const [owner, name, ...extra] = repository.split('/');
  if (!owner || !name || extra.length || !/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(name)) {
    throw new Error(`Invalid repository name for Git fetch: ${repository}`);
  }
  return `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(name)}.git`;
}

class GitBlobBatchReader {
  constructor(gitExecutable, gitDirectory, environment, repository) {
    this.repository = repository;
    this.pending = [];
    this.active = null;
    this.buffer = Buffer.alloc(0);
    this.stderr = '';
    this.failure = null;
    this.process = spawn(
      gitExecutable,
      ['-c', 'credential.helper=', '--git-dir', gitDirectory, 'cat-file', '--batch'],
      { env: environment, stdio: ['pipe', 'pipe', 'pipe'] },
    );
    this.process.stdout.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.consumeOutput();
    });
    this.process.stdout.on('error', (error) => this.fail(error));
    this.process.stderr.on('data', (chunk) => {
      if (this.stderr.length < MAX_GIT_OUTPUT_BYTES) {
        this.stderr += chunk.toString('utf8').slice(0, MAX_GIT_OUTPUT_BYTES - this.stderr.length);
      }
    });
    this.process.on('error', (error) => this.fail(error));
    this.exitPromise = new Promise((resolve, reject) => {
      this.process.once('close', (code, signal) => {
        if (code === 0) resolve();
        else reject(new Error(this.commandError(`cat-file exited with ${code ?? signal}`)));
      });
    });
    this.exitPromise.catch((error) => this.fail(error));
  }

  read(sha) {
    if (this.failure) return Promise.reject(this.failure);
    if (this.process.stdin.destroyed) {
      return Promise.reject(new Error(`Git blob reader is closed for ${this.repository}`));
    }
    return new Promise((resolve, reject) => {
      this.pending.push({ sha, resolve, reject });
      this.process.stdin.write(`${sha}\n`, (error) => {
        if (error) this.fail(error);
      });
    });
  }

  consumeOutput() {
    while (!this.failure) {
      if (!this.active) {
        const newline = this.buffer.indexOf(0x0a);
        if (newline < 0) return;
        const header = this.buffer.subarray(0, newline).toString('ascii');
        this.buffer = this.buffer.subarray(newline + 1);
        const request = this.pending.shift();
        if (!request) {
          this.fail(new Error(`Unexpected cat-file output for ${this.repository}`));
          return;
        }
        const parts = header.split(' ');
        if (
          parts.length === 2
          && parts[0].toLowerCase() === request.sha.toLowerCase()
          && parts[1] === 'missing'
        ) {
          request.resolve(null);
          continue;
        }
        const size = Number(parts[2]);
        if (
          parts.length !== 3
          || parts[0].toLowerCase() !== request.sha.toLowerCase()
          || parts[1] !== 'blob'
          || !Number.isSafeInteger(size)
          || size < 0
        ) {
          this.fail(new Error(`Invalid cat-file response for ${request.sha} in ${this.repository}`));
          return;
        }
        this.active = { request, size };
      }

      const { request, size } = this.active;
      if (this.buffer.length < size + 1) return;
      if (this.buffer[size] !== 0x0a) {
        this.fail(new Error(`Invalid cat-file blob terminator for ${request.sha} in ${this.repository}`));
        return;
      }
      const content = this.buffer.subarray(0, size);
      this.buffer = this.buffer.subarray(size + 1);
      this.active = null;
      request.resolve(content.toString('utf8'));
    }
  }

  fail(error) {
    if (this.failure) return;
    this.failure = error instanceof Error ? error : new Error(String(error));
    this.active?.request.reject(this.failure);
    this.active = null;
    for (const request of this.pending.splice(0)) request.reject(this.failure);
    this.process.kill();
  }

  commandError(message) {
    const detail = this.stderr.trim();
    return detail
      ? `Git ${message} for ${this.repository}: ${detail}`
      : `Git ${message} for ${this.repository}`;
  }

  async close() {
    if (!this.process.stdin.destroyed) this.process.stdin.end();
    await this.exitPromise;
    if (this.failure) throw this.failure;
  }
}

/** Fetches shallow branch snapshots and reads Git objects without REST blob/tree calls. */
export class GitRepositoryReader {
  constructor({
    token,
    repository,
    remoteUrl = createRemoteUrl(repository),
    maxBlobBytes,
    gitExecutable = 'git',
  }) {
    if (!Number.isSafeInteger(maxBlobBytes) || maxBlobBytes < 0) {
      throw new Error('maxBlobBytes must be a non-negative integer');
    }
    this.token = token;
    this.repository = repository;
    this.remoteUrl = remoteUrl;
    this.maxBlobBytes = maxBlobBytes;
    this.gitExecutable = gitExecutable;
    this.omittedBlobShas = new Set();
    this.gitDirectory = null;
    this.temporaryDirectory = null;
    this.blobReader = null;
  }

  async prepare(branches) {
    if (!branches.length) return;
    this.temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'gitsentinel-git-'));
    this.gitDirectory = path.join(this.temporaryDirectory, 'repository.git');
    const askPassPath = path.join(this.temporaryDirectory, 'askpass.sh');
    fs.writeFileSync(askPassPath, [
      '#!/bin/sh',
      'case "$1" in',
      '  *Username*) printf "%s\\n" "x-access-token" ;;',
      '  *) printf "%s\\n" "$GITSENTINEL_GIT_TOKEN" ;;',
      'esac',
      '',
    ].join('\n'));
    fs.chmodSync(askPassPath, 0o700);

    try {
      await this.executeGit(['init', '--bare', '--quiet', this.gitDirectory]);
      await this.runGit(['remote', 'add', 'origin', this.remoteUrl]);
      const refspecs = branches.map((branch, index) => (
        `+refs/heads/${branch.name}:refs/gitsentinel/branch-${index}`
      ));
      await this.runGit([
        'fetch',
        '--quiet',
        '--no-tags',
        '--depth=1',
        `--filter=blob:limit=${this.maxBlobBytes + 1}`,
        'origin',
        ...refspecs,
      ], { authenticate: true, maxBuffer: MAX_GIT_OUTPUT_BYTES });

      for (const [index, branch] of branches.entries()) {
        const fetchedSha = (await this.runGit(['rev-parse', `refs/gitsentinel/branch-${index}`]))
          .toString('utf8')
          .trim();
        if (fetchedSha !== branch.commit.sha) {
          throw new Error(
            `Branch ${this.repository}@${branch.name} changed during fetch `
            + `(expected ${branch.commit.sha}, fetched ${fetchedSha})`,
          );
        }
      }
      this.blobReader = new GitBlobBatchReader(
        this.gitExecutable,
        this.gitDirectory,
        this.gitEnvironment(),
        this.repository,
      );
    } catch (error) {
      await this.close();
      throw error;
    }
  }

  async getCommitTreeSha(commitSha) {
    return (await this.runGit(['rev-parse', `${commitSha}^{tree}`])).toString('utf8').trim();
  }

  async loadTreeData(treeSha) {
    const entries = [];
    let pending = Buffer.alloc(0);
    const parseRecord = (record) => {
      const separator = record.indexOf(0x09);
      if (separator < 0) throw new Error(`Invalid Git tree entry in ${this.repository}`);
      const [mode, type, sha, rawSize] = record
        .subarray(0, separator)
        .toString('ascii')
        .trim()
        .split(/\s+/);
      if (!mode || !type || !sha) throw new Error(`Invalid Git tree entry in ${this.repository}`);

      const entry = {
        path: record.subarray(separator + 1).toString('utf8'),
        mode,
        type,
        sha,
      };
      if (type === 'blob') {
        if (rawSize === '-') {
          entry.size = this.maxBlobBytes + 1;
          this.omittedBlobShas.add(sha);
        } else {
          entry.size = Number(rawSize);
          if (!Number.isSafeInteger(entry.size) || entry.size < 0) {
            throw new Error(`Invalid blob size for ${entry.path} in ${this.repository}`);
          }
        }
      }
      entries.push(entry);
    };

    await this.runGitStream(['ls-tree', '-r', '-l', '-z', treeSha], (chunk) => {
      pending = Buffer.concat([pending, chunk]);
      let end = pending.indexOf(0);
      while (end >= 0) {
        parseRecord(pending.subarray(0, end));
        pending = pending.subarray(end + 1);
        end = pending.indexOf(0);
      }
      if (pending.length > MAX_TREE_RECORD_BYTES) {
        throw new Error(`Git tree entry is too large in ${this.repository}`);
      }
    });
    if (pending.length) throw new Error(`Incomplete Git tree output for ${this.repository}`);
    return { tree: entries };
  }

  createBlobFetcher() {
    if (!this.blobReader) throw new Error(`Git reader is not ready for ${this.repository}`);
    return (sha) => {
      if (this.omittedBlobShas.has(sha)) return Promise.resolve(null);
      return this.blobReader.read(sha);
    };
  }

  async runGit(args, options = {}) {
    if (!this.gitDirectory) throw new Error(`Git repository is not prepared for ${this.repository}`);
    return this.executeGit([
      '-c',
      'credential.helper=',
      '--git-dir',
      this.gitDirectory,
      ...args,
    ], options);
  }

  async executeGit(args, { authenticate = false, maxBuffer = MAX_GIT_OUTPUT_BYTES } = {}) {
    try {
      const { stdout } = await execFileAsync(this.gitExecutable, args, {
        encoding: 'buffer',
        maxBuffer,
        env: this.gitEnvironment(authenticate),
      });
      return stdout;
    } catch (error) {
      const detail = error.stderr?.toString('utf8').trim() || error.message;
      throw new Error(`Git command failed for ${this.repository}: ${detail}`, { cause: error });
    }
  }

  async runGitStream(args, onData) {
    if (!this.gitDirectory) throw new Error(`Git repository is not prepared for ${this.repository}`);
    await new Promise((resolve, reject) => {
      const child = spawn(
        this.gitExecutable,
        ['-c', 'credential.helper=', '--git-dir', this.gitDirectory, ...args],
        { env: this.gitEnvironment(), stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let stderr = '';
      let parseError;
      child.stdout.on('data', (chunk) => {
        if (parseError) return;
        try {
          onData(chunk);
        } catch (error) {
          parseError = error;
          child.kill();
        }
      });
      child.stderr.on('data', (chunk) => {
        if (stderr.length < MAX_GIT_OUTPUT_BYTES) {
          stderr += chunk.toString('utf8').slice(0, MAX_GIT_OUTPUT_BYTES - stderr.length);
        }
      });
      child.on('error', reject);
      child.on('close', (code, signal) => {
        if (parseError) {
          reject(parseError);
        } else if (code !== 0) {
          const detail = stderr.trim();
          reject(new Error(
            detail
              ? `Git ls-tree failed for ${this.repository}: ${detail}`
              : `Git ls-tree exited with ${code ?? signal} for ${this.repository}`,
          ));
        } else {
          resolve();
        }
      });
    });
  }

  gitEnvironment(authenticate = false) {
    const environment = {
      ...process.env,
      GIT_TERMINAL_PROMPT: '0',
    };
    if (authenticate) {
      environment.GIT_ASKPASS = path.join(this.temporaryDirectory, 'askpass.sh');
      environment.GITSENTINEL_GIT_TOKEN = this.token;
    }
    return environment;
  }

  async close() {
    try {
      await this.blobReader?.close();
    } finally {
      this.blobReader = null;
      if (this.temporaryDirectory) {
        fs.rmSync(this.temporaryDirectory, { recursive: true, force: true });
        this.temporaryDirectory = null;
        this.gitDirectory = null;
      }
    }
  }
}
