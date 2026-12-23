"""The decision tree: what to do about each vulnerable package line.

A line is one package on one major version (minimatch 3.x). One decision covers
every advisory the tree looked at on that line, so an upgrade never leaves one
of them behind and two decisions never pull the same package different ways.

The tree:

1. Malware?                                        (scan)  yes -> remove now
2. Every advisory fixed in the same major line?    (scan)  direct -> upgrade
                                                           transitive -> pin with a scoped override
                                                           no -> 3
3. Is the vulnerable code reachable?               (you)   no -> accept, with an expiry
                                                           yes -> change: major upgrade, replace or sidestep

Automatic suggestions stay inside the major line, so they stay inside the ^M
ranges the parents ask for. A pin only covers versions below the fix on that
line, so copies on other lines or already safe are not touched.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from supply_scan import decisions as decide
from supply_scan.match import version_tuple

TREE = [
    {
        "id": "malware",
        "question": "Malware?",
        "auto": True,
        "answers": [
            {"value": "yes", "label": "yes", "outcome": "remove"},
            {"value": "no", "label": "no", "next": "fix"},
        ],
    },
    {
        "id": "fix",
        "question": "Every advisory fixed in the same major line?",
        "auto": True,
        "answers": [
            {"value": "direct", "label": "yes, direct", "outcome": "upgrade"},
            {"value": "transitive", "label": "yes, transitive", "outcome": "pin"},
            {"value": "no", "label": "no", "next": "reachable"},
        ],
    },
    {
        "id": "reachable",
        "question": "Is the vulnerable code reachable?",
        "auto": False,
        "answers": [
            {"value": "no", "label": "no", "outcome": "accept"},
            {"value": "yes", "label": "yes", "outcome": "change"},
        ],
    },
]

OUTCOMES = {
    "remove": {"label": "Remove now", "decision": "replace"},
    "upgrade": {"label": "Upgrade", "decision": "upgrade"},
    "pin": {"label": "Pin with a scoped override", "decision": "override"},
    "accept": {"label": "Accept", "decision": "accept"},
    "change": {"label": "Change: major upgrade, replace or sidestep", "decision": None},
    "ask": {"label": "Needs your answer: is the vulnerable code reachable?", "decision": None},
}
CHANGE_KINDS = ("upgrade", "replace", "sidestep")
ACCEPT_DAYS = 90
ACCEPT_DAYS_DEV = 180


@dataclass
class Line:
    ecosystem: str
    name: str
    line: str
    packages: list = field(default_factory=list)
    findings: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.line)

    @property
    def versions(self) -> list[str]:
        return sorted({package.version or "-" for package in self.packages}, key=_version_sort(self.ecosystem))

    @property
    def direct(self) -> bool:
        return any(package.direct for package in self.packages)

    @property
    def dev(self) -> bool:
        return all(package.dev for package in self.packages)

    @property
    def graph(self) -> bool:
        return any(package.via is not None for package in self.packages)

    @property
    def parents(self) -> list[str]:
        names = {name for package in self.packages for name in (package.via or ())}
        names.discard(self.name)
        return sorted(names)

    @property
    def ids(self) -> list[str]:
        found: set[str] = set()
        for finding in self.findings.values():
            found.update(decide.finding_ids(finding))
        return sorted(found)

    @property
    def malware(self) -> bool:
        return any(finding.kind == "malware" for finding in self.findings.values())

    @property
    def unfixed(self) -> list[str]:
        """Advisories on this line with no fixed release."""
        return sorted(finding.osv_id for finding in self.findings.values() if not finding.fixed_in)

    @property
    def target(self) -> str | None:
        """The release that fixes every advisory on every version of this line."""
        if self.unfixed:
            return None
        fixes = [package.recommend for package in self.packages if self.findings_for(package)]
        if not fixes or any(not fix for fix in fixes):
            return None
        keys = [(version_tuple(fix, self.ecosystem), fix) for fix in fixes]
        if any(key is None for key, _fix in keys):
            return None
        return max(keys, key=lambda item: item[0])[1]

    @property
    def same_line(self) -> bool:
        target = self.target
        return bool(target) and decide.line_of(target, self.ecosystem) == self.line

    @property
    def pin_range(self) -> str | None:
        target = self.target
        if not target or not self.same_line:
            return None
        return f">={_floor(self.line)} <{target}"

    def findings_for(self, package) -> list:
        ids = set(self.findings)
        return [finding for finding in package.vulns if finding.osv_id in ids]


def _floor(line: str) -> str:
    parts = line.split(".")
    if len(parts) == 2:
        return f"{parts[0]}.{parts[1]}.0"
    return f"{parts[0]}.0.0"


def _version_sort(ecosystem: str):
    def key(version: str):
        parsed = version_tuple(version, ecosystem)
        return (0, parsed) if parsed is not None else (1, str(version))
    return key


def build_lines(packages: list, keep=None) -> list[Line]:
    """Vulnerable packages grouped into lines.

    keep(package, finding) picks the findings that count. On a line where none of
    them count, every finding on it counts instead, so a line someone wants to
    decide on still gets a suggestion.
    """
    lines: dict[tuple, Line] = {}
    for package in packages:
        if package.unchecked_reason or not package.vulns:
            continue
        key = (package.ecosystem, package.name, decide.line_of(package.version, package.ecosystem))
        line = lines.setdefault(key, Line(*key))
        line.packages.append(package)
    for line in lines.values():
        chosen = {}
        for package in line.packages:
            for finding in package.vulns:
                if keep is None or keep(package, finding):
                    chosen.setdefault(finding.osv_id, finding)
        if not chosen:
            for package in line.packages:
                for finding in package.vulns:
                    chosen.setdefault(finding.osv_id, finding)
        line.findings = chosen
    return list(lines.values())


def walk(line: Line, answers: dict | None = None) -> dict:
    """The line's path through the tree: steps, outcome, and what to save.

    answers holds the person's answers ({"reachable": "no"}). Without one, a
    line that needs it ends on "ask".
    """
    answers = answers or {}
    steps: list[dict] = []
    if line.malware:
        steps.append({"node": "malware", "answer": "yes", "auto": True, "text": "malware"})
        return _result(line, steps, "remove")
    steps.append({"node": "malware", "answer": "no", "auto": True, "text": "not malware"})
    target = line.target
    if target and line.same_line:
        where = "direct" if line.direct else "transitive"
        steps.append({"node": "fix", "answer": where, "auto": True, "text": f"fixed in {target} ({line.line}.x)"})
        return _result(line, steps, "upgrade" if line.direct else "pin")
    if line.unfixed:
        why = "no fix for " + ", ".join(line.unfixed[:3]) + (" and more" if len(line.unfixed) > 3 else "")
    elif target:
        why = f"fix only in {target}, a new major"
    else:
        why = "no single fixed version"
    steps.append({"node": "fix", "answer": "no", "auto": True, "text": why})
    answer = answers.get("reachable")
    if answer not in ("yes", "no"):
        return _result(line, steps, "ask")
    steps.append({
        "node": "reachable", "answer": answer, "auto": False,
        "text": "reachable" if answer == "yes" else "not reachable",
    })
    return _result(line, steps, "change" if answer == "yes" else "accept")


def _result(line: Line, steps: list[dict], outcome: str) -> dict:
    suggest: dict = {"decision": OUTCOMES[outcome]["decision"]}
    if outcome in ("upgrade", "pin", "change"):
        suggest["target"] = line.target
    if outcome == "accept" or outcome == "ask":
        suggest["expires_days"] = ACCEPT_DAYS_DEV if line.dev else ACCEPT_DAYS
        suggest["note_required"] = True
    if outcome == "ask":
        suggest["reachable"] = "no" if line.dev else None
    return {
        "outcome": outcome,
        "label": OUTCOMES[outcome]["label"],
        "steps": steps,
        "path": [f"{step['node']}:{step['answer']}" for step in steps],
        "suggest": suggest,
    }


def answers_from(entry: dict | None) -> dict:
    """The person's answers recorded in a decision's path."""
    found = {}
    for step in (entry or {}).get("path") or []:
        node, _sep, answer = str(step).partition(":")
        if node == "reachable":
            found[node] = answer
    return found


def triage(packages: list, decisions: list[dict] | None = None, keep=None, today=None) -> list[dict]:
    """One row per vulnerable line, for the JSON report, the page and the markdown report."""
    rows = []
    for line in build_lines(packages, keep):
        entry = decide.line_decision(line.ecosystem, line.name, line.line, decisions)
        result = walk(line, answers_from(entry))
        row = {
            "ecosystem": line.ecosystem,
            "name": line.name,
            "line": line.line,
            "versions": line.versions,
            "ids": line.ids,
            "direct": line.direct,
            "dev": line.dev,
            "parents": line.parents if line.graph else None,
            "target": line.target,
            "pin": line.pin_range,
            **result,
        }
        if entry is not None:
            row["decision"] = {**entry, "status": decide.line_status(entry, line, today)}
        rows.append(row)
    rows.sort(key=lambda row: (row["ecosystem"], row["name"], row["line"]))
    return rows


def conflicts(rows: list[dict]) -> list[str]:
    """Decisions that pull against each other. Shown, never applied."""
    found: list[str] = []
    by_name: dict[tuple, list[dict]] = {}
    for row in rows:
        by_name.setdefault((row["ecosystem"], row["name"]), []).append(row)
    upgrades = {
        (row["ecosystem"], row["name"])
        for row in rows
        if row.get("decision") and row["decision"]["decision"] in ("upgrade", "replace")
    }
    for (ecosystem, name), group in by_name.items():
        pins = [row for row in group if row.get("decision") and row["decision"]["decision"] == "override"]
        targets = {row["decision"].get("target") for row in pins if row["decision"].get("target")}
        if len(targets) > 1 and len({row["line"] for row in pins}) < len(pins):
            found.append(f"{name}: pins on the same line point at different versions ({', '.join(sorted(targets))})")
    for row in rows:
        entry = row.get("decision")
        if not entry:
            continue
        if entry["decision"] == "accept" and row["outcome"] in ("upgrade", "pin"):
            found.append(
                f"{row['name']} {row['line']}.x is accepted, but a fix in the same line exists ({row['target']})"
            )
        parents = row.get("parents") or []
        if entry["decision"] == "accept" and len(parents) == 1 and (row["ecosystem"], parents[0]) in upgrades:
            found.append(f"{row['name']} {row['line']}.x is accepted, but it is covered by the upgrade of {parents[0]}")
    return found


def pnpm_overrides(rows: list[dict]) -> dict[str, str]:
    """One scoped pin per line the tree sends to "pin"."""
    pins = {}
    for row in rows:
        if row["outcome"] == "pin" and row.get("pin") and row.get("target"):
            pins[f"{row['name']}@{row['pin']}"] = row["target"]
    return dict(sorted(pins.items()))


def mermaid(counts: dict[str, int] | None = None) -> str:
    """The tree as a Mermaid flowchart, with this scan's count on each outcome."""
    counts = counts or {}

    def label(outcome: str) -> str:
        text = OUTCOMES[outcome]["label"].split(":")[0]
        count = counts.get(outcome)
        return f"{text} ({count})" if count else text

    return "\n".join([
        "flowchart TD",
        '  malware{"Malware?"} -->|yes| remove["' + label("remove") + '"]',
        '  malware -->|no| fix{"Every advisory fixed<br/>in the same major line?"}',
        '  fix -->|yes, direct| upgrade["' + label("upgrade") + '"]',
        '  fix -->|yes, transitive| pin["' + label("pin") + '"]',
        '  fix -->|no| reachable{"Is the vulnerable<br/>code reachable?"}',
        '  reachable -->|no| accept["' + label("accept") + '"]',
        '  reachable -->|yes| change["' + label("change") + '"]',
        '  reachable -.->|not answered yet| ask["Waiting for an answer' + (f" ({counts['ask']})" if counts.get("ask") else "") + '"]',
    ])
