# supply-scan

Zero-dependency Python 3.11+ dependency vulnerability scanner, lockfile graph tracer, and major-line triage advisor backed by [OSV](https://osv.dev).

## What it does

- **Reads lockfiles without installing anything** across npm, pnpm, yarn, Bun, PyPI (requirements, uv, Poetry, Pipenv, PDM, pylock), Go, Cargo, Maven/Gradle, RubyGems, Composer, Dart/Pub, NuGet, Elixir, Haskell, Conan, and R.
- **Traces where transitive packages come from (`via` / `path`)** for npm (v2/v3), pnpm (v6/v9), and yarn lockfiles, separating peer edges from direct dependency chains.
- **Groups findings by major version line** (`minimatch 3.x`) and walks a 3-step decision tree into direct upgrades, scoped transitive pins (`minimatch@>=3.0.0 <3.1.4`), or reachability-based accepts.
- **Tracks team decisions in git (`supply-scan-decisions.json`)** with expiry dates, version-drift checks, new-advisory detection, and conflict warnings.
- **Pure Python standard library** — `pyproject.toml` declares zero third-party packages. Git is only needed for remote URL targets.

## Install & Quick Start

```bash
pip install .
```

Then run from anywhere (or without installing via `python -m supply_scan`):

```bash
supply-scan <git-url-or-local-path>
supply-scan <git-url-or-local-path> --markdown
supply-scan <git-url-or-local-path> --html
supply-scan <git-url-or-local-path> --strict
supply-scan <git-url-or-local-path> --no-cache
```

The command writes `supply-scan-report.json` beside the current directory and prints the text report. `--html` also writes `supply-scan-report.html`. `--markdown` writes `supply-scan-report.md`: the verdict and rule, a "What to do" decision-tree breakdown with a scoped `pnpm.overrides` block and Mermaid chart, failing package tables (direct first, versions merged, upgrade version, linked GHSA/CVE ids with OSV summaries), and collapsed advisory lists.

Exit codes: `0` = no failing finding, `1` = at least one failing finding, `2` = target or lookup could not be completed.

Pass/fail rule: any single finding at or above the threshold fails the run (`high` by default, `medium` with `--strict`, or `--fail-on critical|high|medium|low|unknown|none`). Malware advisories always fail. Dev-only dependencies are skipped unless `--strict`. Packages without a pinned version are listed as unchecked, not failed. An active `accept` in `supply-scan-decisions.json` at the target root (or `--decisions`) stops the listed advisories from failing (not expired, same version, not malware).

Full command-line guide (options, exit codes, CI, batches, decisions): [docs/CLI.md](docs/CLI.md).

## Local UI

```bash
supply-scan-serve
```

(or `python -m supply_scan.serve`, or `server.bat` on Windows). It listens on `127.0.0.1:8765` unless `--port` is set, and serves the local triage page (`supply_scan/gui/index.html`).

## Offline Tests

```bash
python -m unittest tests.test_scan
```

## Limitations

The scan reads versions already written in a lockfile or literal manifest in the repository. It does not install packages, and a version range without a lock stays unchecked. Vulnerability data comes from OSV (cached for 24 hours by default). The local UI is bound to `127.0.0.1` only. Parent mapping (`via`) currently covers npm, pnpm, and yarn lockfiles.
