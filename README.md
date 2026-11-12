# Clean-git

GitSentinel scans repositories and branches visible to `SENTINEL_PAT`. Each completed
scan creates a plain-text report in `scan-logs/`, named with its UTC start date and
time. The report lists findings with repository, branch, and file path, plus the
result of any cleanup action (for example, a direct fix, an opened pull request, or
a failure).

The scanner checks tracked JavaScript and TypeScript files, extensionless `init`
files, `package.json`, `.env`, and common root configuration files (including
`app.config.ts`, `eas.json`, `global.css`, `google-services.json`, `tailwind.config.*`,
`next.config.*`, and `postconfig`). It excludes dependency and generated-output
directories such as `node_modules`, `dist`, and `build`. Files over 400 KB are
reported as skipped and make the scan incomplete.

Detectors cover `node init` package scripts, environment-backed base64/eval loaders,
the rotating-array obfuscator structure in the supplied samples, and source
anomalies: 50 or more spaces/tabs before code, JavaScript lines over 2,500
characters, and invisible/bidirectional Unicode controls. A recognized appended
payload is removed only when its boundary can be isolated. A confirmed malicious
extensionless `init` file is deleted and its package hooks are removed; ambiguous
anomalies are reported for manual review rather than silently rewriting legitimate
source. Run summaries distinguish fixed files from unresolved findings and explain
why a scan is incomplete. Detailed errors and stack traces are written to
`scan-logs/errors/`, uploaded with the report artifact, and committed by the workflow.

Reusable advanced checks are exported from `lib/advanced-detectors.mjs`:
`inspectJavaScriptObfuscation` reports obfuscator, dynamic-execution, decoded-data,
and identifier-randomness indicators, while `inspectOtherLanguageBackdoors`
checks Python, Rust build scripts, shell, PowerShell, and batch files. These checks
report suspicious patterns for review and do not automatically rewrite those files.
The scanner also recursively decodes readable base64 and hex content up to depth 3
(configurable from 0 to 10 with `SENTINEL_DECODE_DEPTH`), re-scans decoded text, and
logs any detected patterns, URLs, and IP addresses in the report and action log.
It never contacts extracted URLs or IPs; malformed, binary, or unsupported payloads
are skipped. The reusable `inspectRecursiveEncodedContent` function is exported by
`lib/recursive-decoder.mjs`.

Repository and branch scanning is concurrent. `SENTINEL_CONCURRENCY` controls the
number of repositories/branches scanned at once (default `4`, maximum `16`); GitHub
API requests remain separately rate-limited.

The GitHub Actions workflow defaults to `fix`, including scheduled runs. This mode
checks `main`, `master`, `develop`, `staging`, and `development`, committing fixes
directly when possible and opening a pull request for protected branches. Choose
`fix-all` to apply the same behavior across every branch, `pr` to open pull requests
for fixes on every branch, or `report` for read-only scanning across every branch.
The workflow also commits each new report to the checked-out branch and needs
`contents: write` permission. The scan uses the `SENTINEL_PAT` repository secret;
`SENTINEL_MODE` can override the workflow default.