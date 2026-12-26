# supply-scan

release/v0.1.0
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

=======
Dependency vulnerability scanner with a CLI and local web UI. Pure Python 3.11+, zero third-party packages.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-2ea44f)](#quick-start)
[![OSV](https://img.shields.io/badge/data-OSV.dev-0c6b62)](https://osv.dev)

`supply-scan` reads lockfiles and manifests across 14 ecosystems without installing packages, queries [OSV](https://osv.dev) for known vulnerabilities and malware, maps where transitive dependencies come from, and helps you record triage decisions in git.

![supply-scan web UI showing a scan of dubinc/dub with 3,079 packages and 171 vulnerable findings](docs/screenshots/ui-scan-oled.png)

---

## What it does

- **No third-party dependencies.** Runs on the Python 3.11+ standard library. Git is only needed for remote repository URLs.
- **No package installs.** Reads pinned versions straight from lockfiles and manifests. Unpinned ranges stay listed as *unchecked* instead of passing quietly.
- **14 ecosystems.** Covers npm/pnpm/Yarn/Bun, PyPI, crates.io, Go, Maven/Gradle, Packagist, RubyGems, Pub, NuGet, Hex, Hackage, ConanCenter, CRAN, and Git submodules.
- **Dependency provenance (`via`).** Parses `package-lock.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), and `yarn.lock` graphs so each transitive finding shows which direct dependency pulled it in.
- **Triage decisions in git.** Walks each vulnerable package line through a short decision tree (remove, upgrade, scoped override, or accept with an expiry) stored in `supply-scan-decisions.json`.
- **Local web UI.** Run scans, browse history, diff two scans or branches side by side, and edit decisions locally. Includes 7 themes (`OLED`, `Midnight`, `Harbor`, `Paper`, `Signal`, `Dusk`, `Brutal`).
- **Reports and CI exit codes.** Colored terminal output with clickable OSV links, plus JSON, HTML, and Markdown reports (including a Mermaid chart and a `pnpm.overrides` snippet).

---

## Terminal CLI

On a real terminal, `supply-scan` prints a neon banner (6 palettes, rotating each run), phase progress bars, severity-colored findings with clickable `GHSA`/`CVE` links, upgrade targets, and an exit verdict. In pipes and CI, styling is turned off automatically.

![Terminal CLI showing neon gradient banner, completed progress bars, and scan summary](docs/screenshots/cli-banner-progress.png)

![Terminal CLI showing severity-colored findings, clickable advisory links, upgrade targets, and exit code verdict](docs/screenshots/cli-report-verdict.png)

---

## Local Web UI

Run `python -m supply_scan.serve` (or `server.bat` on Windows) to open the local interface on `127.0.0.1:8765`.

### Expanded advisories and inline triage

Expand any package line to inspect its GHSA/CVE advisories, fixed versions, and answer the reachability prompt inline.

![Expanded advisories and inline triage](docs/screenshots/ui-triage-oled.png)

### Side-by-side branch comparison

Diff any two saved scans or branches to see new vulnerabilities, fixed ones, version changes, and added packages.

![Side-by-side branch comparison showing new, fixed, and changed findings](docs/screenshots/ui-compare-oled.png)

---

## Quick Start

### Requirements

- Python 3.11 or newer (`pyproject.toml` has no third-party dependencies).
- Git (only needed when scanning remote URLs).

### Command Line

```bash
# Scan a local folder
python -m supply_scan .

# Scan a remote repo (default or specific branch)
python -m supply_scan https://github.com/dubinc/dub.git --branch main

# Write a Markdown report with the "What to do" triage section and Mermaid chart
python -m supply_scan . --markdown

# Also write an HTML report, or fail on medium severity and dev dependencies
python -m supply_scan . --html --strict

# Skip the 24-hour OSV cache
python -m supply_scan . --no-cache
```

Every run writes `supply-scan-report.json` in the current directory and prints the text report. When scanning multiple targets (up to 4 at once, or via `--batch repos.json`), output files are numbered (`supply-scan-report-1.json`, etc.).

Full CLI reference (all flags, batch files, private repos via `GITHUB_TOKEN`/`GH_TOKEN`, environment variables): [docs/CLI.md](docs/CLI.md).

### Local Web UI

```bash
python -m supply_scan.serve
```

On Windows, `server.bat` starts the server and opens the page. It binds to `127.0.0.1` on port `8765` unless `--port` is passed.

---

## Supported Ecosystems

| Ecosystem | Lockfiles & Manifests |
|---|---|
| **npm** (JS / TS) | `package-lock.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1/Berry), `bun.lock`, `package.json` |
| **PyPI** (Python) | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `pylock*.toml`, `requirements*.txt`, `pyproject.toml` |
| **crates.io** (Rust) | `Cargo.lock`, `Cargo.toml` |
| **Go** | `go.mod` |
| **Maven** (Java / Kotlin) | `pom.xml`, `gradle.lockfile`, `buildscript-gradle.lockfile`, `libs.versions.toml`, `gradle/verification-metadata.xml` |
| **Packagist** (PHP) | `composer.lock`, `composer.json` |
| **RubyGems** (Ruby) | `Gemfile.lock`, `gems.locked`, `Gemfile` |
| **Pub** (Dart / Flutter) | `pubspec.lock`, `package_config.json`, `pubspec.yaml` |
| **NuGet** (.NET) | `packages.lock.json`, `packages.config`, `*.deps.json` |
| **Hex** (Elixir) | `mix.lock` |
| **Hackage** (Haskell) | `cabal.project.freeze`, `stack.yaml.lock` |
| **ConanCenter** (C / C++) | `conan.lock` |
| **CRAN** (R) | `renv.lock` |
| **Git** | `.gitmodules` (submodules and nested checkouts by commit) |

---

## Pass / Fail Rules & Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | No finding breaks the rule |
| `1` | At least one finding breaks the rule |
| `2` | Target clone, OSV lookup, or decisions file failed |

- Any single finding at or above the threshold fails the run. The default threshold is `high`, `medium` with `--strict`, or whatever `--fail-on critical|high|medium|low|unknown|none` sets.
- Malware advisories always fail, even if accepted.
- Dev-only dependencies are skipped unless `--strict` is passed.
- Unchecked packages (no pinned version) are listed in the report and do not fail the run.
- An unexpired `accept` in `supply-scan-decisions.json` (at the target root, or passed with `--decisions`) suppresses failure for the version and advisory IDs it lists. Scans only read this file and never write to it.

---

## Triage & Decisions

Decisions apply to a **package line** (one package on one major version, like `minimatch 3.x`) so every advisory on that line is handled together.

```mermaid
flowchart TD
    A["1. Malware? (scan)"] -->|Yes| B["Remove now (no accept)"]
    A -->|No| C["2. Every advisory fixed in same major? (scan)"]
    C -->|"Yes, direct"| D["Upgrade to fix"]
    C -->|"Yes, transitive"| E["Scoped override / pin"]
    C -->|No| F["3. Vulnerable code reachable? (you)"]
    F -->|No| G["Accept with expiry + note"]
    F -->|Yes| H["Major upgrade, replace, or sidestep"]
```

- For a local folder, the web UI can write decisions directly into `supply-scan-decisions.json`, merging with existing entries on disk.
- For remote repos, the web UI keeps local drafts until you export `supply-scan-decisions.json` and commit it.
- Each scan checks every decision and marks it `active`, `expired`, `stale-version`, `new-advisory`, or `resolved`.

---

## CI (GitHub Actions)

When `CI` is set, the banner, progress bar, and colors are skipped automatically.

```yaml
name: supply-scan
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Scan dependencies
        run: python -m supply_scan . --fail-on high --markdown supply-scan-report.md
      - name: Upload reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: supply-scan
          path: |
            supply-scan-report.md
            supply-scan-report.json
```

---

## Tests

Offline test suite:
 main
```bash
python -m unittest tests.test_scan
```

---

## Limitations

 release/v0.1.0
The scan reads versions already written in a lockfile or literal manifest in the repository. It does not install packages, and a version range without a lock stays unchecked. Vulnerability data comes from OSV (cached for 24 hours by default). The local UI is bound to `127.0.0.1` only. Parent mapping (`via`) currently covers npm, pnpm, and yarn lockfiles.

- Only reads versions already written in lockfiles or pinned literals; ranges without a lockfile remain unchecked.
- Vulnerability data comes from [OSV](https://osv.dev) and is cached for 24 hours (`--no-cache` forces fresh lookups).
- The web UI is local only (`127.0.0.1`).
- Parent mapping (`via`) currently covers npm, pnpm, and yarn lockfiles; other ecosystems show findings without `via` chains.
main
