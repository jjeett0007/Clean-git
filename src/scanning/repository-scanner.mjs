import { FIX_MODES, selectBranches } from '../config/scan-config.mjs';
import { BudgetError } from '../github/github-api-client.mjs';
import { GitRepositoryReader } from '../github/git-repository-reader.mjs';
import { mapLimit } from '../shared/parallel.mjs';
import { MAX_FILE_BYTES } from './scan-constants.mjs';

/** Scans one repository's selected branches and delegates any required writes. */
export class RepositoryScanner {
  constructor({
    config,
    apiClient,
    fixService,
    analyzeEntries,
    state,
    report,
    resumptionStore,
    resumptionLogPath,
    completedBranches,
    repositoryReaderFactory = (options) => new GitRepositoryReader(options),
    logger = console,
  }) {
    Object.assign(this, {
      config,
      apiClient,
      fixService,
      analyzeEntries,
      state,
      report,
      resumptionStore,
      resumptionLogPath,
      completedBranches,
      repositoryReaderFactory,
      logger,
    });
  }

  async scanRepositories(repositories) {
    await mapLimit(repositories, this.config.concurrency, (repository) => this.scanRepository(repository));
  }

  async scanRepository(repository) {
    const fullName = repository.full_name;
    this.report.repos++;
    const canFix = this.config.mode !== 'report' && repository.permissions?.push && !repository.archived;
    const branches = selectBranches(
      await this.apiClient.getAllPages(`/repos/${fullName}/branches`),
      this.config.mode,
    );
    const branchesToFetch = branches.filter((branch) => {
      if (branch.name.startsWith('sentinel/')) return false;
      const resumeKey = JSON.stringify([fullName, branch.name]);
      const stateKey = `${fullName}#${branch.name}`;
      return this.completedBranches.get(resumeKey) !== branch.commit.sha
        && this.state.heads[stateKey] !== branch.commit.sha;
    });
    const reader = branchesToFetch.length
      ? this.repositoryReaderFactory({
        token: this.config.token,
        repository: fullName,
        maxBlobBytes: MAX_FILE_BYTES,
      })
      : null;
    const treeCache = new Map();
    try {
      await reader?.prepare(branchesToFetch);
      const fetchText = reader?.createBlobFetcher();
      await mapLimit(branches, this.config.concurrency, (branch) => (
        this.scanBranch(repository, branch, { canFix, reader, treeCache, fetchText })
      ));
    } finally {
      await reader?.close();
    }
  }

  async scanBranch(repository, branch, { canFix, reader, treeCache, fetchText }) {
    if (branch.name.startsWith('sentinel/')) return;
    this.report.branches++;

    const fullName = repository.full_name;
    const stateKey = `${fullName}#${branch.name}`;
    const resumeKey = JSON.stringify([fullName, branch.name]);
    if (this.completedBranches.get(resumeKey) === branch.commit.sha) {
      this.report.resumed++;
      return;
    }
    if (this.state.heads[stateKey] === branch.commit.sha) {
      this.report.skipped++;
      this.recordCompletedBranch(fullName, branch.name, branch.commit.sha);
      return;
    }

    if (!reader || !fetchText) {
      throw new Error(`Git repository reader is not ready for ${fullName}@${branch.name}`);
    }
    const treeSha = await reader.getCommitTreeSha(branch.commit.sha);
    const result = await this.getScanResult({
      repository: fullName,
      branch: branch.name,
      treeSha,
      reader,
      fetchText,
      treeCache,
    });

    if (result.incomplete) {
      this.report.incomplete = true;
      this.report.incompleteReasons.push(
        ...result.incompleteReasons.map((reason) => `${fullName}@${branch.name}: ${reason}`),
      );
    }
    if (!result.findings.length) {
      this.state.heads[stateKey] = branch.commit.sha;
      this.recordCompletedBranch(fullName, branch.name, branch.commit.sha);
      return;
    }

    this.addFindings(fullName, branch.name, result.findings);
    const high = result.findings.some((finding) => finding.severity === 'high');
    if (!high && !result.fixes.length && !result.incomplete) {
      this.state.heads[stateKey] = branch.commit.sha;
      this.recordCompletedBranch(fullName, branch.name, branch.commit.sha);
      return;
    }
    if (!result.fixes.length) {
      this.recordCompletedBranch(fullName, branch.name, branch.commit.sha);
      return;
    }
    if (!canFix) {
      this.report.actions.push({ repo: fullName, branch: branch.name, result: 'report only (mode or permissions)' });
      this.recordCompletedBranch(fullName, branch.name, branch.commit.sha);
      return;
    }

    await this.applyFixes(repository, branch, branch.commit.sha, treeSha, result, stateKey);
    this.recordCompletedBranch(fullName, branch.name, this.state.heads[stateKey] || branch.commit.sha);
  }

  async getScanResult({ repository, branch, treeSha, reader, fetchText, treeCache }) {
    let resultPromise = treeCache.get(treeSha);
    if (!resultPromise) {
      resultPromise = (async () => {
        const tree = await this.apiClient.loadTreeData(treeSha, repository, branch);
        reader.markLargeBlobs(tree.tree);
        const largeBlobs = new Map(tree.tree
          .filter((entry) => entry.type === 'blob' && entry.size > MAX_FILE_BYTES)
          .map((entry) => [entry.sha, entry]));
        const fetchWithApiFallback = async (sha) => {
          const content = await fetchText(sha);
          if (content !== null) return content;
          const entry = largeBlobs.get(sha);
          if (!entry) return null;
          return this.apiClient.getBlobText(repository, sha, entry.size);
        };
        const result = await this.analyzeEntries(tree.tree, fetchWithApiFallback, this.state.clean);
        if (tree.truncated) {
          result.findings.push({
            path: '(tree)',
            kind: 'truncated',
            severity: 'low',
            detail: 'tree too large, scan incomplete',
          });
          result.incomplete = true;
          result.incompleteReasons.push('recursive Git tree response was truncated');
        }
        result.newClean.forEach((sha) => this.state.clean.add(sha));
        return result;
      })();
      treeCache.set(treeSha, resultPromise);
    }
    return resultPromise;
  }

  addFindings(repository, branch, findings) {
    for (const finding of findings) {
      this.report.findings.push({ repo: repository, branch, ...finding });
    }
    const high = findings.some((finding) => finding.severity === 'high');
    this.logger.log(`${repository}@${branch}: ${findings.length} finding(s)${high ? ' [HIGH]' : ''}`);
    for (const finding of findings.filter((item) => item.kind.startsWith('decoded-'))) {
      this.logger.log(`  -> ${finding.path}: ${finding.detail}`);
    }
  }

  async applyFixes(repository, branch, headSha, treeSha, result, stateKey) {
    try {
      const commitSha = await this.fixService.createFixCommit(
        repository.full_name,
        headSha,
        treeSha,
        result.fixes,
      );
      let action;
      if ((FIX_MODES.has(this.config.mode) || this.config.mode === 'fix-all') && !branch.protected) {
        const response = await this.apiClient.request(
          `/repos/${repository.full_name}/git/refs/heads/${encodeURI(branch.name)}`,
          { method: 'PATCH', body: { sha: commitSha, force: false } },
        );
        action = response.status === 200
          ? 'fixed in place'
          : await this.fixService.openFixPullRequest(
            repository.full_name,
            branch.name,
            headSha,
            commitSha,
            result.findings,
          );
        if (response.status === 200) this.state.heads[stateKey] = commitSha;
      } else {
        action = await this.fixService.openFixPullRequest(
          repository.full_name,
          branch.name,
          headSha,
          commitSha,
          result.findings,
        );
      }

      this.report.actions.push({
        repo: repository.full_name,
        branch: branch.name,
        result: action,
        ...(action === 'fixed in place' ? {
          fixedPaths: result.fixes.map((fix) => fix.path),
          deletedPaths: result.fixes.filter((fix) => fix.content === null).map((fix) => fix.path),
        } : {}),
      });
      this.logger.log(`  -> ${action}`);
    } catch (error) {
      if (error instanceof BudgetError) throw error;
      this.report.actions.push({
        repo: repository.full_name,
        branch: branch.name,
        result: `fix failed: ${error.message}`,
      });
    }
  }

  recordCompletedBranch(repository, branch, sha) {
    this.resumptionStore.append(this.resumptionLogPath, {
      type: 'completed',
      repo: repository,
      branch,
      sha,
      at: new Date().toISOString(),
    });
    const key = JSON.stringify([repository, branch]);
    this.completedBranches.delete(key);
    this.completedBranches.set(key, sha);
  }
}
