import { BudgetError } from '../github/github-api-client.mjs';
import { RepositoryScanner } from './repository-scanner.mjs';
import { selectRepositories } from '../config/scan-config.mjs';

/** Coordinates authentication, repository selection, scanning, checkpointing, and reports. */
export class GitSentinelScanner {
  constructor({
    config,
    apiClient,
    fixService,
    stateStore,
    resumptionStore,
    reportWriter,
    analyzeEntries,
    logger = console,
  }) {
    Object.assign(this, {
      config,
      apiClient,
      fixService,
      stateStore,
      resumptionStore,
      reportWriter,
      analyzeEntries,
      logger,
    });
  }

  async run() {
    const state = this.stateStore.load();
    const report = this.createReport();
    let phase = 'startup';
    let resumptionLogPath;
    let resumptionReady = false;
    let scanCompleted = false;
    let completedBranches = new Map();

    try {
      if (!this.config.token) throw new Error('SENTINEL_PAT is not set');

      phase = 'authentication';
      const authentication = await this.apiClient.request('/user');
      if (authentication.status !== 200) {
        throw new Error(`GitHub authentication failed (${authentication.status})`);
      }
      const login = authentication.data?.login;
      if (typeof login !== 'string' || !login.trim()) {
        throw new Error('GitHub authentication response did not include the account login');
      }
      this.logger.log(`Authenticated as ${login} | mode=${this.config.mode}`);

      const scope = this.config.createResumptionScope(login);
      resumptionLogPath = this.resumptionStore.pathFor(scope);
      const previousResumption = this.resumptionStore.load(resumptionLogPath, scope);
      completedBranches = previousResumption.completed;
      resumptionReady = true;
      this.resumptionStore.append(resumptionLogPath, {
        type: previousResumption.existed ? 'resumed' : 'started',
        at: new Date().toISOString(),
        completedBranches: completedBranches.size,
      });
      if (previousResumption.existed) {
        this.logger.log(`Resuming ${completedBranches.size} completed branch(es) from ${resumptionLogPath}`);
      }

      phase = 'repository discovery';
      const repositories = await this.discoverRepositories(login);
      phase = 'repository and branch scanning';
      const repositoryScanner = new RepositoryScanner({
        config: this.config,
        apiClient: this.apiClient,
        fixService: this.fixService,
        analyzeEntries: this.analyzeEntries,
        state,
        report,
        resumptionStore: this.resumptionStore,
        resumptionLogPath,
        completedBranches,
        logger: this.logger,
      });
      await repositoryScanner.scanRepositories(repositories);
      scanCompleted = true;
    } catch (error) {
      report.incomplete = true;
      report.budgetLimited = error instanceof BudgetError;
      const logPath = this.reportWriter.saveError(error, phase);
      const message = error instanceof Error ? error.message : String(error);
      report.errors.push({ phase, message, logPath });
      report.incompleteReasons.push(`${phase}: ${message}`);
      this.logger.error(`GitSentinel error during ${phase}: ${message}. Details: ${logPath}`);
      if (resumptionReady) this.savePausedCheckpoint(report, resumptionLogPath, completedBranches, message);
    } finally {
      this.stateStore.save(state);
    }

    if (scanCompleted && !report.incomplete) {
      this.stateStore.clear();
      this.logger.log('Cleared .sentinel-state after successful scan');
      if (resumptionReady) {
        this.resumptionStore.clearAll();
        this.logger.log(`Cleared resumption checkpoints for all choices after ${this.config.mode} completed`);
      }
    }
    const exitCode = this.finishReport(report);
    return { report, exitCode };
  }

  createReport() {
    return {
      startedAt: new Date().toISOString(),
      mode: this.config.mode,
      repos: 0,
      branches: 0,
      skipped: 0,
      incomplete: false,
      incompleteReasons: [],
      resumed: 0,
      resumable: false,
      budgetLimited: false,
      resolvedHigh: 0,
      unresolvedHigh: 0,
      findings: [],
      actions: [],
      errors: [],
    };
  }

  async discoverRepositories(login) {
    let repositories = await this.apiClient.getAllPages(
      '/user/repos?affiliation=owner,collaborator,organization_member&visibility=all&sort=pushed',
    );
    const known = new Set(repositories.map((repo) => repo.full_name.toLowerCase()));
    for (const name of this.config.extraRepositories) {
      if (known.has(name.toLowerCase())) continue;
      const response = await this.apiClient.request(`/repos/${name}`);
      if (response.status !== 200) {
        throw new Error(`Could not load extra repository ${name} (${response.status})`);
      }
      repositories.push(response.data);
    }
    return selectRepositories(repositories, this.config.mode, login).filter((repository) => {
      const fullName = repository.full_name.toLowerCase();
      const owner = repository.owner.login.toLowerCase();
      return fullName !== this.config.repository
        && !this.config.exclude.includes(fullName)
        && !this.config.exclude.includes(owner);
    });
  }

  savePausedCheckpoint(report, logPath, completedBranches, message) {
    try {
      const lastCompleted = [...completedBranches.entries()].at(-1);
      const lastScanned = lastCompleted
        ? {
          repo: JSON.parse(lastCompleted[0])[0],
          branch: JSON.parse(lastCompleted[0])[1],
          sha: lastCompleted[1],
        }
        : null;
      this.resumptionStore.append(logPath, {
        type: 'paused',
        at: new Date().toISOString(),
        reason: message,
        lastScanned,
      });
      report.resumable = true;
      report.resumptionLogPath = logPath;
    } catch (error) {
      const messageText = error instanceof Error ? error.message : String(error);
      report.incompleteReasons.push(`could not save resumption checkpoint: ${messageText}`);
      this.logger.error(`Could not save resumption checkpoint: ${messageText}`);
    }
  }

  finishReport(report) {
    report.incompleteReasons = [...new Set(report.incompleteReasons)];
    const fixedPaths = new Set(report.actions
      .filter((action) => action.result === 'fixed in place')
      .flatMap((action) => action.fixedPaths.map((filePath) => `${action.repo}@${action.branch}:${filePath}`)));
    const highFindings = report.findings.filter((finding) => finding.severity === 'high');
    const unresolvedHigh = highFindings.filter((finding) => (
      finding.kind === 'manual-review'
      || !fixedPaths.has(`${finding.repo}@${finding.branch}:${finding.path}`)
    ));
    report.resolvedHigh = highFindings.length - unresolvedHigh.length;
    report.unresolvedHigh = unresolvedHigh.length;

    report.finishedAt = new Date().toISOString();
    this.reportWriter.saveReport(report);
    this.reportWriter.writeStepSummary(report);

    const failureReasons = [];
    if (report.unresolvedHigh && !report.budgetLimited) {
      failureReasons.push(`${report.unresolvedHigh} high-severity finding(s) remain unresolved`);
    }
    if (report.incomplete && (!report.budgetLimited || !report.resumable)) {
      failureReasons.push(`scan incomplete${report.incompleteReasons.length ? `: ${report.incompleteReasons.join('; ')}` : ''}`);
    }
    if (failureReasons.length) {
      this.logger.error(`GitSentinel failed: ${failureReasons.join('; ')}`);
    }
    return failureReasons.length ? 1 : 0;
  }
}
