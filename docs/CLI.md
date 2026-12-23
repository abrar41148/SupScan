# supply-scan CLI guide

Scan a repository or folder for dependency versions with known vulnerabilities, from the terminal. The command reads lockfiles and manifests, asks [OSV](https://osv.dev) about every resolved package, prints a report, and exits with a code you can use in CI.

## Quick start

```
python -m supply_scan <git-url-or-local-path>
```

Needs Python 3.11 or newer. Git is only needed for remote URLs. There are no third-party Python packages.

```
python -m supply_scan .                                            # the current folder
python -m supply_scan https://github.com/dubinc/dub.git           # a remote repo
python -m supply_scan https://github.com/dubinc/dub.git --branch main
python -m supply_scan . --markdown                                 # also write a markdown report
```

The scan prints the report, writes `supply-scan-report.json`, and exits `0`, `1` or `2`.

## What you see

On a terminal, a scan shows, in order:

1. A neon banner. The gradient moves to the next of six on every run.
2. A progress bar with one line per phase: cloning, counting files, reading manifests, looking up packages, fetching advisories. Finished phases keep a tick.
3. The report, coloured by severity.
4. A one-line result: **PASS**, **FAIL** or **ERROR**, with the exit code.

The banner, bar, colours and result line only appear on a real terminal. In pipes, redirected output and CI they are skipped, so logs and files stay clean.

### Severity colours

| Severity | Colour |
|---|---|
| critical | bold hot pink-red |
| high | orange |
| medium | yellow |
| low | cyan |
| unknown | grey |
| malware | white on red |

Green is used for `fixed in …`, `upgrade to …` and clean results; red for `no patched release`.

### Clickable advisory ids

Every GHSA and CVE id in the report is a link to its page on osv.dev. In Windows Terminal, VS Code's terminal, iTerm2 and most modern terminals, hold **Ctrl** (**Cmd** on macOS) and click the id. Terminals that do not support links just show the plain id. Links are only added on a real terminal, so saved and piped output stays plain text.

## Pass or fail

The exit code is the contract:

| Exit code | Meaning |
|---|---|
| `0` | No finding breaks the rule |
| `1` | At least one finding breaks the rule |
| `2` | The target or the lookup could not be completed |

The rule, in full:

- A **single** finding at or above the threshold fails the run. There is no count.
- The threshold is `high` by default (so any high or critical fails), `medium` with `--strict`, or whatever `--fail-on` says.
- **Malware** advisories always fail.
- **Dev-only** dependencies are skipped unless you pass `--strict`.
- Packages that **could not be checked** (for example, no pinned version) are not counted. They are listed in the report.
- A finding with an unexpired `accept` in the decisions file does not fail (see [Decisions](#decisions)). Malware fails even when accepted.
- Whether a fix exists, and decisions saved only on the page, do not change the exit code.

```
python -m supply_scan . --fail-on critical    # only critical (and malware) fails
python -m supply_scan . --strict               # medium and worse, dev dependencies included
python -m supply_scan . --fail-on none         # only malware fails
```

## Options

| Option | What it does |
|---|---|
| `targets` | A git URL (`http`, `https`, `git@`) or a local folder. Up to four for a batch scan. |
| `--branch NAME` | Branch to clone. Without it, the repo's default branch. Local folders ignore it. |
| `--batch FILE` | Scan the targets in a JSON file (see below). Up to four. |
| `--strict` | Also fail on dev dependencies and medium severity. |
| `--fail-on LEVEL` | Lowest severity that fails: `critical`, `high`, `medium`, `low`, `unknown` or `none`. |
| `--decisions FILE` | Use this decisions file instead of `supply-scan-decisions.json` at the target root. Applies to every target in a batch. |
| `--json PATH` | Where to write the JSON report. Default `supply-scan-report.json`. |
| `--html [PATH]` | Also write an HTML copy of the text report. Default `supply-scan-report.html`. Single target only. |
| `--markdown [PATH]` | Also write the markdown report. Default `supply-scan-report.md`. |
| `--no-banner` | Skip the banner. |
| `--no-progress` | Skip the progress bar. |
| `--no-cache` | Ask OSV again instead of reusing answers from the last 24 hours. |
| `--zip-advisories` | Fill in short advisories from OSV's bulk exports in the cache when possible. |
| `--git-token TOKEN` | GitHub token for private HTTPS repos. Also read from `GITHUB_TOKEN` or `GH_TOKEN`. |

## Reports

| File | Contents | When |
|---|---|---|
| Terminal text | Every vulnerable package and its advisories, with the version to upgrade to | Always |
| `supply-scan-report.json` | The full machine-readable result | Always |
| `--markdown` | The verdict and rule, a "What to do" section (each failing package line sorted by the decision tree: remove, upgrade, scoped pin, or needs your answer, with a pnpm overrides block and a Mermaid chart), tables of failing packages (direct first, versions merged, where each transitive one comes in), linked GHSA/CVE ids with the OSV summary, the decisions that apply, and a collapsed list of every advisory per failing package | On request |
| `--html` | The text report in a web page | On request |

The markdown report is built only from the scan and OSV advisory text, nothing is added by hand. It is meant for pull requests, tickets and handoffs. Each advisory links to its page on osv.dev.

With several targets, each file name gets an index: `supply-scan-report-1.json`, `supply-scan-report-2.json`, and so on.

### Where a package comes from

For `package-lock.json` (v2 and v3), `pnpm-lock.yaml` (v6 and v9) and `yarn.lock`, the scan reads the dependency graph. Each package then records `via`, the direct dependencies whose tree reaches it, and `path`, one shortest chain from a direct dependency to it. The text report prints `via next > postcss > nanoid`, and the JSON report has both fields. Other lockfiles leave them out.

A peer dependency does not count as bringing a package in: `next-auth` names `next` as a peer, but the app is what installs `next`. A peer that nothing else reaches (pnpm's `autoInstallPeers`) keeps the peer link.

The report's `Brought in by` column and the GUI's `via` line come from this graph.

With a v9 pnpm lock, a transitive package that only dev dependencies reach now counts as dev-only. Earlier versions counted every transitive package in a v9 lock as prod.

## Decisions

### The unit: a package line

A decision covers one **package line**: one package on one major version, such as `minimatch 3.x`. (For 0.x versions in npm, crates.io, Go, Pub and Hex the minor counts, so `xmldom 0.8.x` and `0.9.x` are separate lines.) One decision covers every advisory on the line, so an upgrade never fixes one advisory and leaves another, and two decisions never pull the same package different ways.

### The decision tree

The scan answers what it can. A person answers at most one question per line.

```
1. Malware?                                         (scan)
   yes -> Remove now. Accept is not offered.
2. Every advisory fixed in the same major line?     (scan)
   yes, direct     -> Upgrade to the fix
   yes, transitive -> Pin with a scoped override: name@>=M.0.0 <fix -> fix
   no              -> 3
3. Is the vulnerable code reachable?                (you; dev-only lines start on "no")
   no  -> Accept, with an expiry (90 days, 180 for dev-only) and a note
   yes -> Change: a major upgrade, a replacement, or a sidestep (config or code)
```

Why this does not interfere with other dependencies:

- **Automatic suggestions stay in the major line.** A same-major upgrade or pin stays inside the `^M` ranges the parents ask for. Anything that crosses a major goes to question 3.
- **Pins are scoped.** `minimatch@>=3.0.0 <3.1.4` only moves 3.x copies below the fix. Copies on 5.x, and 3.x copies already at 3.1.4 or later, are not touched. Each line gets its own pin.
- **Shared work shows once.** An upgrade lists the lines it is the only way in for, and a pin lists every parent it sits under.
- **Conflicts are shown, never applied.** Examples: an accept on a line that has a same-major fix, or an accept on a line whose only parent is being upgraded.

The markdown report's **What to do** section has one group per outcome (Remove now, Upgrade, Pin, Needs your answer, Already decided). It includes a ready-to-paste `pnpm.overrides` block for pnpm, and the tree as a Mermaid chart with this scan's counts. pnpm 11 reads `overrides` from `pnpm-workspace.yaml` instead of `package.json`, so check the selector form against your pnpm version.

### The decisions file

Commit decisions as `supply-scan-decisions.json` at the root of the scanned repo, so they are reviewed in pull requests and every scan, including CI, reads them. **A scan only reads this file. It never writes it.**

```json
{
  "version": 2,
  "decisions": [
    {
      "ecosystem": "npm",
      "name": "minimatch",
      "line": "3",
      "version": "3.0.4",
      "ids": ["GHSA-f8q6-p94x-37v3"],
      "decision": "override",
      "target": "3.1.4",
      "path": ["malware:no", "fix:transitive"],
      "owner": "kim"
    },
    {
      "ecosystem": "npm",
      "name": "uuid",
      "line": "8",
      "version": "8.3.2",
      "ids": ["GHSA-w5hq-g745-h8pq"],
      "decision": "accept",
      "path": ["malware:no", "fix:no", "reachable:no"],
      "owner": "sam",
      "expires": "2027-03-31",
      "note": "Only used by a build script, never on user input."
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `ecosystem`, `name` | Required. |
| `line` | The major line, e.g. `3` or `0.8`. Empty covers every line of the package. |
| `version` | The version it was decided for. An accept made for another version is flagged. Empty means any version on the line. |
| `ids` | Required. The advisories the decision covers (GHSA, CVE or any id OSV lists). |
| `decision` | `upgrade`, `override` (pin), `sidestep`, `replace` or `accept`. |
| `target` | The version an upgrade or pin moves to. |
| `path` | The answers that led here, e.g. `reachable:no`. Shown in the report. |
| `owner`, `note` | Optional. |
| `expires` | An accept is good through this date. For a plan it is the due date. |

Each decision gets a status on every scan:

| Status | Meaning | Fails the run |
|---|---|---|
| `active` | It applies. | Only plans fail. An active accept does not. |
| `expired` | The accept's date has passed. | Yes |
| `stale-version` | The accept was made for another version (3.0.4, now 3.0.5). | Yes, until someone re-confirms it |
| `new-advisory` | The line has an advisory the decision does not list. | Yes, for that advisory |
| `resolved` | Nothing vulnerable is left on the line. | No. It is listed so it can be removed. |

Only an `active` accept stops a finding failing. Malware always fails. A file that is not valid stops the scan with exit `2`, so a typo cannot quietly drop a decision. Files in the first format (one `id`, no `line`) still load.

### Deciding on the page

**Decide for <line>** walks the tree. It shows the scan's answers, asks the reachability question when it is needed, and prefills the outcome.

- **Local folder:** for a folder on this machine, **Save to repo** re-reads `supply-scan-decisions.json` at that moment, changes only that line, and writes the file back, so edits made since the scan are kept.
- **Remote URL or browser-picked folder:** the page saves a local draft instead. Drafts never change the exit code until **Export decisions** writes the file and you commit it. The export merges the drafts with the decisions in the open scan, so if the file has changed since that scan, merge by hand.

## Scanning private repos

Pass a GitHub token so the clone can authenticate:

```
python -m supply_scan https://github.com/you/private.git --git-token ghp_xxx
```

Better: set `GITHUB_TOKEN` (or `GH_TOKEN`) in your environment and leave the flag off, so the token does not end up in your shell history.

## Scanning several repos at once

```
python -m supply_scan https://github.com/a/one.git https://github.com/b/two.git
```

Or from a file, which also lets each target pick its own branch:

```json
{
  "strict": false,
  "targets": [
    { "target": "https://github.com/a/one.git", "branch": "main" },
    { "target": "https://github.com/b/two.git", "branch": "release" },
    { "target": "C:\\work\\local-app" }
  ]
}
```

```
python -m supply_scan --batch repos.json
```

Rules for batches: at most four targets, one shared OSV lookup, and one failed target does not stop the others. The exit code is the worst of all: `2` if any target failed, otherwise `1` if any failed the rule, otherwise `0`. `strict: true` in the file applies to every target.

## Using it in CI

A scan in CI needs no flags to stay quiet: when the `CI` environment variable is set, the banner, progress bar and colours are skipped.

GitHub Actions example:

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
      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: supply-scan
          path: |
            supply-scan-report.md
            supply-scan-report.json
```

The step fails the job when a finding breaks the rule (exit `1`) or the scan could not run (exit `2`). The reports are uploaded even when it fails. This assumes the tool is available in the repo being scanned, for example vendored or installed with `pip install` from a checkout of supply-scan.

## Environment variables

| Variable | Effect |
|---|---|
| `GITHUB_TOKEN`, `GH_TOKEN` | Token for private HTTPS clones |
| `NO_COLOR` | Turns colours off (the banner and bar also stay uncoloured) |
| `CI` | Skips the banner, progress bar and colours |
| `SUPPLY_SCAN_NO_BANNER` | Skips the banner |

## Cache and saved state

OSV answers are reused for 24 hours, so repeat scans are fast. They live in the `supply-scan` folder under `%LOCALAPPDATA%` on Windows, `$XDG_CACHE_HOME` if set, or `~/.cache`. The same folder holds the saved GUI scans, the page's draft decisions (`decisions.json`), and a small file, `banner.json`, which remembers the last banner gradient. Use `--no-cache` to force fresh answers.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Exit `2` | The clone failed (bad URL, no access, wrong branch) or OSV could not be reached. The message goes to stderr. |
| Exit `0` but a package is missing | It had no pinned version, so it is listed as unchecked, not scanned. Commit a lockfile. |
| Authentication errors on a private repo | Pass `--git-token`, or set `GITHUB_TOKEN`. |
| Garbled box characters in the banner | The terminal cannot show them. A plain-ASCII version is used automatically on most terminals; `--no-banner` always works. |
| Results look out of date | OSV answers are cached for 24 hours. Use `--no-cache`. |

## Limits

The scan reads versions already written in a lockfile or as a literal in the repository. It does not install packages, and a version range without a lock stays unchecked. Vulnerability data comes from OSV, so an advisory that OSV does not have yet will not show up.
