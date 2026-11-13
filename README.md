# Clean-git

GitSentinel scans repositories and branches visible to `SENTINEL_PAT`. Each completed
scan creates a plain-text report in `scan-logs/`, named with its UTC start date and
time. The report lists findings with repository, branch, and file path, plus the
result of any cleanup action (for example, a direct fix, an opened pull request, or
a failure). Files too large to scan are listed in a dated
`scan-logs/large-files/` log for manual fixing; the log is included in the run artifact
and committed with the scan logs.
If GitHub's API request budget is exhausted, completed repository/branch work is
checkpointed in `scan-logs/resumptions/` with the selected mode and scan scope. A later
run with the same scope skips completed branches and continues; a completed scan
removes all resumption checkpoints, including stale checkpoints from other choices.
Runs that pause or fail preserve checkpoints for resumption. API-budget pauses are
reported as resumable and do not fail the workflow when the checkpoint is saved.

Repository, branch, and tree metadata still use the REST API; tree metadata supplies
exact file sizes. For file contents, GitSentinel performs a shallow Git fetch of the
selected branch heads and reads blobs locally, instead of making a REST request for
every file. Large blobs are excluded by Git's blob-size filter when the server
supports it. If an oversized scan candidate is omitted from the Git fetch, GitSentinel
falls back to the Git blob API while API budget remains; the API supports blobs up to
100 MB. Larger files are logged for manual fixing. A bulk fetch can transfer small
blobs from excluded or generated directories too, even though the scanner does not
analyze those paths.

The scanner checks tracked JavaScript and TypeScript files, extensionless `init`
files, `package.json`, `.env`, and common root configuration files (including
`app.config.ts`, `eas.json`, `global.css`, `google-services.json`, `tailwind.config.*`,
`next.config.*`, and `postconfig`). It excludes dependency and generated-output
directories such as `node_modules`, `dist`, `build`, `coverage`, `.next`,
`.open-next`, `.nuxt`, `.output`, `.vite`, `.nx`, and common cache/deployment output
directories. Files over 30 MB are reported in the manual-fix log when they cannot
be read. Oversized files that the Git blob API cannot return make the scan
incomplete if they would otherwise be analyzed; other oversized tracked files in
included paths are logged without blocking the scan. Excluded directories are
omitted from findings and size logs.

Detectors cover `node init` package scripts, environment-backed base64/eval loaders,
the rotating-array obfuscator structure in the supplied samples, and source
anomalies: 50 or more spaces/tabs before code, JavaScript lines over 2,500
characters, and invisible/bidirectional Unicode controls. A recognized appended
payload is removed only when its boundary can be isolated. A confirmed malicious
extensionless `init` file is deleted and its package hooks are removed; ambiguous
anomalies are reported for manual review rather than silently rewriting legitimate
source. A confirmed remote-code service-worker loader is logged as compromised and
fix-enabled modes delete the entire worker file; report-only modes leave it
untouched. Run summaries distinguish changed and deleted files from unresolved
findings and explain why a scan is incomplete. Detailed errors and stack traces
are written to `scan-logs/errors/`, uploaded with the report artifact, and
committed by the workflow.

Reusable advanced checks are exported from `src/scanning/advanced-detectors.mjs`:
`inspectJavaScriptObfuscation` reports obfuscator, dynamic-execution, decoded-data,
and identifier-randomness indicators, while `inspectOtherLanguageBackdoors`
checks Python, Rust build scripts, shell, PowerShell, and batch files. These checks
report suspicious patterns for review and do not automatically rewrite those files.
The scanner also recursively decodes readable base64 and hex content up to depth 3
(configurable from 0 to 10 with `SENTINEL_DECODE_DEPTH`), re-scans decoded text, and
logs any detected patterns, URLs, and IP addresses in the report and action log.
It never contacts extracted URLs or IPs; malformed, binary, or unsupported payloads
are skipped. The reusable `inspectRecursiveEncodedContent` function is exported by
`src/scanning/recursive-decoder.mjs`.

Repository and branch scanning is concurrent. `SENTINEL_CONCURRENCY` controls the
number of repositories and branches scanned at once (default `8`, maximum `16`).
At the default, up to 8 repositories and 8 branches per repository can be processed
at once. GitHub API requests are separately limited to 16 in flight. The workflow
accepts `SENTINEL_CONCURRENCY` as a repository variable; higher concurrency can
increase both Git fetch traffic and REST API usage.

Manually dispatched runs always scan selected branches, rather than skipping branch heads
found in the saved scan-state cache. Scheduled runs continue using that cache to skip
unchanged branch heads. Resumption checkpoints remain separate and are only used to
continue an interrupted scan.

## Code structure

The executable [`sentinel.mjs`](./sentinel.mjs) is the composition root: it reads
configuration, constructs the services, and starts `GitSentinelScanner`.
Implementation is split by responsibility:

- `src/config/scan-config.mjs`: immutable environment settings and scan-mode selection.
- `src/scanning/git-sentinel-scanner.mjs`: run-level orchestration and lifecycle.
- `src/scanning/repository-scanner.mjs`: repository/branch traversal and finding handling.
- `src/github/github-api-client.mjs`: authenticated, rate-limited REST API requests.
- `src/github/git-repository-reader.mjs`: shallow bulk fetches and local Git object reads.
- `src/github/repository-fix-service.mjs`: Git object writes and pull-request creation.
- `src/state/scan-state-store.mjs` and `src/state/resumption-log-store.mjs`: cached state and resumable progress.
- `src/reporting/scan-report-writer.mjs`: text, JSON, error, and Actions summary output.

Services receive collaborators through constructors, separating responsibilities
(SRP) and keeping dependencies replaceable (DIP). Focused service APIs and composition
avoid a forced inheritance hierarchy while allowing components to evolve independently.
Public classes and non-obvious lifecycle decisions have brief documentation comments.

The GitHub Actions workflow defaults to `fix`, including scheduled runs. This mode
checks `main`, `master`, `develop`, `staging`, and `development`, committing fixes
directly when possible and opening a pull request for protected branches. Choose
`fix-private` or `fix-public` to limit that behavior to private or public repositories,
respectively, while keeping the same branch set. Choose `fix-all` to apply the same
behavior across every branch, `pr` to open pull requests for fixes on every branch, or
`report` for read-only scanning across every branch.
`fix-collab-private` and `fix-collab-public` apply fixes to private or public
repositories owned by someone else that the authenticated account can push to,
including organization and collaborator repositories; they use the same common
branch set.
The workflow also commits each new report to the checked-out branch and needs
`contents: write` permission. The scan uses the `SENTINEL_PAT` repository secret;
`SENTINEL_MODE` can override the workflow default.