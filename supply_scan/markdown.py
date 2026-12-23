"""A short markdown report of one scan: verdict, failing packages, and every advisory behind them."""

from __future__ import annotations

from collections import defaultdict

from supply_scan import decisions as decide
from supply_scan import triage
from supply_scan.inventory import Package
from supply_scan.match import Finding
from supply_scan.report import (
    Snapshot,
    exit_code,
    fail_threshold,
    finding_fails,
)

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
_OSV = "https://osv.dev/vulnerability/"


def _cell(text: object) -> str:
    return " ".join(str(text).split()).replace("|", "/")


def _link(vuln_id: str) -> str:
    return f"[{vuln_id}]({_OSV}{vuln_id})"


def _rank(finding: Finding) -> tuple:
    malware = 0 if finding.kind == "malware" else 1
    return (malware, _ORDER.get(finding.severity, 9), finding.osv_id)


def _ref(finding: Finding) -> str:
    ref = _link(finding.osv_id)
    if finding.cve:
        ref += f" / {_link(finding.cve)}"
    return ref


def _rule(strict: bool, fail_on: str | None) -> str:
    level = fail_threshold(strict, fail_on)
    if level == "none":
        what = "Malware is the only thing that fails the run"
    else:
        severity = {"critical": "any critical", "high": "any high or critical"}.get(level, f"any {level} or worse")
        scope = "any package (dev-only ones included)" if strict else "a non-dev package"
        what = f"Rule: {severity} finding in {scope} fails the run. Malware always fails"
    return f"{what}. Everything below is scan output and OSV advisory text; nothing is added by hand."


def _advisory_header(strict: bool, fail_on: str | None) -> str:
    level = fail_threshold(strict, fail_on)
    return {"high": "High+", "none": "Failing"}.get(level, f"{level.capitalize()}+" if level != "critical" else "Critical")


def _names_cell(names: list[str], limit: int = 8) -> str:
    shown = ", ".join(_cell(name) for name in names[:limit])
    more = len(names) - limit
    return shown + (f" (+{more} more)" if more > 0 else "")


def _severity(finding: Finding) -> str:
    return "malware" if finding.kind == "malware" else finding.severity


def _plural(count: int, word: str, many: str | None = None) -> str:
    return f"{count} {word if count == 1 else (many or word + 's')}"


def _line_name(row: dict) -> str:
    return f"{row['name']} {row['line']}.x" if row["line"][:1].isdigit() else row["name"]


def _path_text(row: dict) -> str:
    return " -> ".join(step["text"] for step in row["steps"])


def _worst_in(row: dict, packages: list[Package]) -> str:
    findings = [
        finding for package in packages
        if package.ecosystem == row["ecosystem"] and package.name == row["name"]
        and decide.line_of(package.version, package.ecosystem) == row["line"]
        for finding in package.vulns if finding.osv_id in row["ids"]
    ]
    return _severity(min(findings, key=_rank)) if findings else "-"


def _on_pnpm(row: dict, packages: list[Package]) -> bool:
    return any(
        package.name == row["name"] and package.manifest.replace("\\", "/").endswith("pnpm-lock.yaml")
        for package in packages
    )


def _what_to_do(rows: list[dict], packages: list[Package]) -> list[str]:
    """The failing lines sorted by the decision tree in triage.py."""
    if not rows:
        return []
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        groups["decided" if row.get("decision") else row["outcome"]].append(row)
    names = {
        "remove": "to remove", "upgrade": "to upgrade", "pin": "to pin",
        "ask": "waiting for an answer", "decided": "already decided",
    }
    parts = [f"{len(groups[key])} {names[key]}" for key in names if groups.get(key)]
    lines = [
        "## What to do",
        "",
        f"{_plural(len(rows), 'failing package line')} (one package on one major version): " + ", ".join(parts) + ".",
        "Each line gets one decision covering all its advisories. Automatic suggestions stay inside the major "
        "line, so they stay inside the ranges the parents ask for.",
        "",
    ]
    if groups.get("remove"):
        lines += ["### Remove now (malware)", "", "| Package | Versions | Advisory |", "|---|---|---|"]
        for row in groups["remove"]:
            lines.append(
                f"| {_cell(row['name'])} | {_cell(', '.join(row['versions']))} | {_cell(', '.join(row['ids'][:3]))} |"
            )
        lines.append("")
    if groups.get("upgrade"):
        sole: dict[str, list[str]] = defaultdict(list)
        for row in rows:
            if not row["direct"] and len(row.get("parents") or ()) == 1:
                sole[row["parents"][0]].append(_line_name(row))
        lines += [
            "### Upgrade (direct, fixed in the same major line)",
            "",
            "| Package | From | To | Worst | Only way in for |",
            "|---|---|---|---|---|",
        ]
        for row in groups["upgrade"]:
            also = sorted(sole.get(row["name"]) or [])
            lines.append(
                f"| {_cell(_line_name(row))} | {_cell(', '.join(row['versions']))} | {_cell(row['target'])} "
                f"| {_worst_in(row, packages)} | {_names_cell(also, 4) or '-'} |"
            )
        lines.append("")
    if groups.get("pin"):
        lines += [
            "### Pin with a scoped override (transitive, fixed in the same major line)",
            "",
            "The pin only covers versions on that line below the fix, so other lines and copies that are already "
            "safe are not touched. A line with one parent can also be cleared by upgrading that parent, if its new "
            "release drops the vulnerable version.",
            "",
            "| Package | Versions | Pin range | To | Worst | Brought in by |",
            "|---|---|---|---|---|---|",
        ]
        for row in groups["pin"]:
            parents = row.get("parents") or []
            brought = f"{len(parents)}: {_names_cell(parents, 4)}" if parents else "-"
            lines.append(
                f"| {_cell(_line_name(row))} | {_cell(', '.join(row['versions']))} | `{_cell(row['pin'])}` "
                f"| {_cell(row['target'])} | {_worst_in(row, packages)} | {brought} |"
            )
        overrides = triage.pnpm_overrides([row for row in groups["pin"] if _on_pnpm(row, packages)])
        if overrides:
            body = ",\n".join(f'      "{key}": "{value}"' for key, value in overrides.items())
            lines += [
                "",
                "For pnpm, in the root `package.json` (pnpm 11 reads `overrides` from `pnpm-workspace.yaml` "
                "instead). Check the selector form against your pnpm version's override docs before relying on it:",
                "",
                "```json",
                '  "pnpm": {',
                '    "overrides": {',
                body,
                "    }",
                "  }",
                "```",
            ]
        lines.append("")
    if groups.get("ask"):
        lines += [
            "### Needs your answer: is the vulnerable code reachable?",
            "",
            "No fix in the same major line, so the scan cannot pick a safe change. If the code is not reachable, "
            "accept it with an expiry and a note. If it is, plan a major upgrade, a replacement or a sidestep.",
            "",
            "| Package | Versions | Why | Worst | Hint |",
            "|---|---|---|---|---|",
        ]
        for row in groups["ask"]:
            hint = "dev-only: accept for 180 days is suggested" if row["dev"] else "-"
            lines.append(
                f"| {_cell(_line_name(row))} | {_cell(', '.join(row['versions']))} "
                f"| {_cell(row['steps'][-1]['text'])} | {_worst_in(row, packages)} | {hint} |"
            )
        lines.append("")
    if groups.get("decided"):
        lines += ["### Already decided", "", "| Package | Decision | Status |", "|---|---|---|"]
        for row in groups["decided"]:
            entry = row["decision"]
            lines.append(
                f"| {_cell(_line_name(row))} | {_cell(entry['decision'])} | {_cell(decide.describe(entry))} |"
            )
        lines.append("")
    counts: dict[str, int] = defaultdict(int)
    for row in rows:
        counts[row["outcome"]] += 1
    lines += [
        "<details><summary>How this was sorted</summary>",
        "",
        "```mermaid",
        triage.mermaid(dict(counts)),
        "```",
        "",
        "</details>",
        "",
    ]
    return lines


def _decisions_section(rows: list[dict], decisions: list[dict]) -> list[str]:
    """Every decision in the file with its status, and the ones that conflict."""
    if not decisions:
        return []
    lines = [
        "## Decisions",
        "",
        "| Package | Decision | Path | Owner | Expires | Status | Note |",
        "|---|---|---|---|---|---|---|",
    ]
    order = {"expired": 0, "stale-version": 1, "new-advisory": 2, "active": 3, "resolved": 4}
    listed = []
    used = set()
    for row in rows:
        entry = row.get("decision")
        if entry:
            used.add(decide.entry_key(entry))
            listed.append((entry["status"], _line_name(row), entry, _path_text(row)))
    for entry in decisions:
        if decide.entry_key(entry) in used:
            continue
        name = f"{entry['name']} {entry['line']}.x" if entry.get("line") else entry["name"]
        listed.append(("resolved", name, entry, " -> ".join(entry.get("path") or [])))
    listed.sort(key=lambda item: (order.get(item[0], 9), item[1]))
    for status, name, entry, path in listed:
        target = f" to {entry['target']}" if entry.get("target") else ""
        lines.append(
            f"| {_cell(name)} | {_cell(entry['decision'] + target)} | {_cell(path or '-')} "
            f"| {_cell(entry.get('owner') or '-')} | {_cell(entry.get('expires') or '-')} | {status} "
            f"| {_cell(entry.get('note') or '')} |"
        )
    open_ended = sum(
        1 for status, _name, entry, _path in listed
        if status == "active" and entry["decision"] == "accept" and not entry.get("expires")
    )
    if open_ended:
        verb = "has" if open_ended == 1 else "have"
        lines += ["", f"{_plural(open_ended, 'accept')} {verb} no expiry date, so they never come back on their own."]
    found = triage.conflicts(rows)
    if found:
        lines += ["", "Conflicts:", ""] + [f"- {_cell(text)}" for text in found]
    lines.append("")
    return lines


def render_markdown(snapshot: Snapshot, *, strict: bool = False, fail_on: str | None = None) -> str:
    packages = snapshot.packages
    decisions = snapshot.decisions
    status = exit_code(packages, strict, fail_on, decisions)

    failing: dict[str, list[Package]] = defaultdict(list)
    for package in packages:
        if any(finding_fails(package, finding, strict, fail_on, decisions) for finding in package.vulns):
            failing[package.name].append(package)

    rows = []
    for name, group in failing.items():
        hits: dict[str, Finding] = {}
        for package in group:
            for finding in package.vulns:
                if finding_fails(package, finding, strict, fail_on, decisions):
                    hits.setdefault(finding.osv_id, finding)
        worst = min(hits.values(), key=_rank)
        plans = sorted({
            decide.describe(found)
            for package in group for finding in package.vulns
            if finding.osv_id in hits and (found := decide.match(package, finding, decisions))
        })
        rows.append({
            "name": name,
            "group": sorted(group, key=lambda package: package.version or ""),
            "direct": any(package.direct for package in group),
            "versions": sorted({package.version or "-" for package in group}),
            "fix": sorted({package.recommend or "none" for package in group}),
            "worst": worst,
            "count": len(hits),
            "plans": plans,
        })
    rows.sort(key=lambda row: (not row["direct"], _rank(row["worst"])[:2], -row["count"], row["name"]))

    vulnerable = sum(1 for package in packages if package.vulns)
    unchecked = [package for package in packages if package.unchecked_reason]
    head = f"# supply-scan: {'FAIL' if status else 'PASS'} (exit {status}) - {snapshot.target}"
    lines = [head, ""]
    where = " on ".join(
        part for part in (f"Commit `{snapshot.commit[:7]}`" if snapshot.commit else None,
                          f"`{snapshot.branch}`" if snapshot.branch else None) if part
    )
    counts = f"Packages: {len(packages)}, vulnerable: {vulnerable}, unchecked: {len(unchecked)}."
    lines.append(f"{where}. {counts}" if where else counts)
    rule = _rule(strict, fail_on)
    if decisions:
        rule += (
            f" Decisions come from `{_cell(snapshot.decisions_source or decide.DECISIONS_FILE)}`;"
            " only an active accept stops a finding failing: not expired, made for this version, and listing"
            " this advisory (malware always fails)."
        )
    lines.append(rule)
    lines.append("")

    failing_lines = {
        (package.ecosystem, package.name, decide.line_of(package.version, package.ecosystem))
        for package in packages
        if any(finding_fails(package, finding, strict, fail_on, decisions) for finding in package.vulns)
    }
    every_line = triage.triage(
        packages, decisions, keep=lambda package, finding: finding_fails(package, finding, strict, fail_on),
    )
    sorted_lines = [row for row in every_line if (row["ecosystem"], row["name"], row["line"]) in failing_lines]
    if rows:
        direct = sum(1 for row in rows if row["direct"])
        lines.append(f"{len(rows)} packages fail ({direct} direct, {len(rows) - direct} transitive).")
        lines.append("")
        lines += _what_to_do(sorted_lines, packages)
        for title, flag in (("Direct dependencies", True), ("Transitive dependencies", False)):
            chosen = [row for row in rows if row["direct"] == flag]
            if not chosen:
                continue
            through = not flag and any(package.via is not None for row in chosen for package in row["group"])
            planned = bool(decisions)
            lines += [
                f"## {title}",
                "",
                f"| Package | Versions in use | Upgrade to | Worst | {_advisory_header(strict, fail_on)} advisories |"
                + (" Comes in through |" if through else "")
                + (" Decision |" if planned else "")
                + " Worst advisory (OSV summary) |",
                "|---|---|---|---|---|" + ("---|" if through else "") + ("---|" if planned else "") + "---|",
            ]
            for row in chosen:
                worst = row["worst"]
                severity = "malware" if worst.kind == "malware" else worst.severity
                via_cell = ""
                if through:
                    names = sorted({name for package in row["group"] for name in (package.via or ())})
                    via_cell = f" {_names_cell(names, 3) or '-'} |"
                plan_cell = f" {_cell('; '.join(row['plans'])) or '-'} |" if planned else ""
                lines.append(
                    f"| {_cell(row['name'])} | {_cell(', '.join(row['versions']))} "
                    f"| {_cell(', '.join(row['fix']))} | {severity} | {row['count']} |{via_cell}{plan_cell}"
                    f" {_ref(worst)}: {_cell(worst.summary)} |"
                )
            lines.append("")

        lines += ["## All advisories for the failing packages", "",
                  "Expand a package to see every advisory for every version in use, all severities.", ""]
        for row in rows:
            group = row["group"]
            total = len({finding.osv_id for package in group for finding in package.vulns})
            lines.append(
                f"<details><summary>{_cell(row['name'])}: {total} advisories "
                f"across {len(group)} version(s)</summary>"
            )
            lines.append("")
            for package in group:
                relation = "direct" if package.direct else "transitive"
                scope = ", dev" if package.dev else ""
                lines.append(
                    f"**{_cell(package.version or '-')}** ({relation}{scope}, {_cell(package.manifest)}): "
                    f"upgrade to {_cell(package.recommend or 'none')}"
                )
                lines.append("")
                for finding in sorted(package.vulns, key=_rank):
                    kind = "malware" if finding.kind == "malware" else finding.severity
                    fixed = f", fixed in {_cell(finding.fixed_in)}" if finding.fixed_in else ""
                    found = decide.match(package, finding, decisions)
                    plan = f" ({_cell(decide.describe(found))})" if found else ""
                    lines.append(f"- {kind}: {_ref(finding)}{fixed}{plan}: {_cell(finding.summary)}")
                lines.append("")
            lines += ["</details>", ""]

    lines += _decisions_section(every_line, decisions)

    dev_only = 0
    accepted = 0
    other: dict[str, int] = defaultdict(int)
    for package in packages:
        for finding in package.vulns:
            if finding_fails(package, finding, strict, fail_on, decisions):
                continue
            if decide.accepted(decide.match(package, finding, decisions)):
                accepted += 1
            elif package.dev:
                dev_only += 1
            else:
                other[finding.severity] += 1
    parts = [f"{dev_only} findings in dev-only packages"]
    levels = [f"{other[level]} {level}" for level in sorted(other, key=lambda level: _ORDER.get(level, 9))]
    if len(levels) > 1:
        levels = [", ".join(levels[:-1]) + " and " + levels[-1]]
    left_out = parts[0] + (", " + levels[0] + " in other packages" if levels else "")
    if accepted:
        left_out += f", and {accepted} accepted"

    lines += ["## Not listed above", ""]
    lines.append(
        f"{left_out}. They do not fail the run. "
        "The full list is in the scan's JSON report and on the supply-scan page."
    )
    if unchecked:
        lines += ["", f"{len(unchecked)} packages could not be checked:", ""]
        for package in unchecked[:20]:
            lines.append(f"- {_cell(package.name)} ({_cell(package.manifest)}): {_cell(package.unchecked_reason)}")
        if len(unchecked) > 20:
            lines.append(f"- ... and {len(unchecked) - 20} more")
    return "\n".join(lines).rstrip() + "\n"
