# Clean-git

GitSentinel scans repositories and branches visible to `SENTINEL_PAT`. Each completed
scan creates a plain-text report in `scan-logs/`, named with its UTC start date and
time. The report lists findings with repository, branch, and file path, plus the
result of any cleanup action (for example, a direct fix, an opened pull request, or
a failure).

The GitHub Actions workflow commits each new report to the checked-out branch. It
needs `contents: write` permission for that commit. The scan itself still uses the
`SENTINEL_PAT` repository secret; `SENTINEL_MODE` controls whether the scan only
reports findings or attempts fixes.