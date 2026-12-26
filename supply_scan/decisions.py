"""What the team decided about a package line: upgrade, override, sidestep, replace, or accept.

A line is one package on one major version (minimatch 3.x); triage.py has the
tree that suggests the decision. The repo copy is supply-scan-decisions.json at
the root of the scanned target, or the file given with --decisions. A scan only
reads it. An active accept stops the advisories it lists from failing the run.
Every other decision is a plan: the finding keeps failing until it is gone.
Malware is never accepted.

Each decision has a status at scan time:

- active: it applies.
- expired: an accept past its expiry date. It fails again.
- stale-version: an accept made for another version on the line. It fails until
  someone re-confirms it.
- new-advisory: the line has an advisory the decision does not list. That
  advisory fails until someone decides on it.
- resolved: nothing vulnerable is left on the line.

The page keeps a local draft in the cache for targets it cannot write to, and
writes straight into a local folder's file otherwise, merging with what is on
disk at that moment.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from supply_scan.cache import default_cache_dir

DECISIONS_FILE = "supply-scan-decisions.json"
KINDS = ("upgrade", "override", "sidestep", "replace", "accept")
_MAX_TEXT = 200
_MAX_NOTE = 1000
_MAX_ENTRIES = 5000
_MAX_IDS = 200
_LEADING = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?")
# ecosystems where a 0.x minor is a breaking line (caret ranges)
_ZERO_MINOR = {"npm", "crates.io", "Go", "Pub", "Hex"}


class DecisionsError(ValueError):
    pass


def line_of(version: str | None, ecosystem: str = "") -> str:
    """The major line a version belongs to: "3" for 3.1.4, "0.4" for 0.4.2 in npm."""
    text = (version or "").strip()
    found = _LEADING.match(text)
    if not found:
        return text
    major, minor = found.group(1), found.group(2)
    if major == "0" and minor is not None and ecosystem in _ZERO_MINOR:
        return f"0.{int(minor)}"
    return str(int(major))


def finding_ids(finding) -> set[str]:
    if isinstance(finding, dict):
        ids = {finding.get("id"), finding.get("cve"), *(finding.get("related_ids") or ())}
    else:
        ids = {finding.osv_id, finding.cve, *(finding.related_ids or ())}
    return {item for item in ids if isinstance(item, str) and item}


def _text(value, field: str, where: str, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise DecisionsError(f"{where}: {field} must be text")
    value = value.strip()
    if required and not value:
        raise DecisionsError(f"{where}: {field} is required")
    if len(value) > limit:
        raise DecisionsError(f"{where}: {field} is longer than {limit} characters")
    return value


def _date(value, field: str, where: str) -> str:
    text = _text(value, field, where, 10)
    if not text:
        return ""
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError:
        raise DecisionsError(f"{where}: {field} must be a date like 2027-01-31") from None


def _texts(value, field: str, where: str, limit: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_IDS:
        raise DecisionsError(f"{where}: {field} must be a list of at most {_MAX_IDS} entries")
    found = []
    for item in value:
        text = _text(item, field, where, limit)
        if text and text not in found:
            found.append(text)
    return found


def clean_entry(item, where: str = "decision") -> dict:
    """One validated decision. Reads the first format (one id, no line) too. Raises DecisionsError."""
    if not isinstance(item, dict):
        raise DecisionsError(f"{where}: must be an object")
    ecosystem = _text(item.get("ecosystem"), "ecosystem", where, _MAX_TEXT, required=True)
    entry = {
        "ecosystem": ecosystem,
        "name": _text(item.get("name"), "name", where, _MAX_TEXT, required=True),
    }
    version = _text(item.get("version"), "version", where, _MAX_TEXT)
    line = _text(item.get("line"), "line", where, _MAX_TEXT) or (line_of(version, ecosystem) if version else "")
    ids = _texts(item.get("ids"), "ids", where, _MAX_TEXT)
    single = _text(item.get("id"), "id", where, _MAX_TEXT)
    if single and single not in ids:
        ids.insert(0, single)
    if not ids:
        raise DecisionsError(f"{where}: at least one advisory id is required")
    entry["line"] = line
    entry["version"] = version
    entry["ids"] = ids
    kind = _text(item.get("decision"), "decision", where, 16, required=True).lower()
    if kind not in KINDS:
        raise DecisionsError(f"{where}: decision must be one of {', '.join(KINDS)}")
    entry["decision"] = kind
    optional = {
        "target": _text(item.get("target"), "target", where, _MAX_TEXT),
        "path": _texts(item.get("path"), "path", where, 40),
        "owner": _text(item.get("owner"), "owner", where, _MAX_TEXT),
        "expires": _date(item.get("expires"), "expires", where),
        "note": _text(item.get("note"), "note", where, _MAX_NOTE),
        "decided": _date(item.get("decided"), "decided", where),
    }
    for field, value in optional.items():
        if value:
            entry[field] = value
    return entry


def entry_key(entry: dict) -> tuple[str, str, str]:
    return (entry["ecosystem"], entry["name"], entry.get("line", ""))


def merge_decisions(base: list[dict], newer: list[dict]) -> list[dict]:
    """base with each entry of newer replacing the one for the same line.

    Two entries for one line with the same decision are one decision covering
    both sets of advisories (how the first file format stored them).
    """
    merged: dict[tuple, dict] = {}
    for entry in base:
        key = entry_key(entry)
        old = merged.pop(key, None)
        if old is not None and old["decision"] == entry["decision"]:
            entry = {**old, **entry, "ids": list(dict.fromkeys(old["ids"] + entry["ids"]))}
        merged[key] = entry
    for entry in newer:
        key = entry_key(entry)
        merged.pop(key, None)
        merged[key] = entry
    return list(merged.values())


def parse_decisions(text: str, source: str = DECISIONS_FILE) -> list[dict]:
    """Read a decisions file: {"decisions": [...]} or a bare list. Raises DecisionsError."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DecisionsError(f"{source} is not valid JSON: {exc.msg} (line {exc.lineno})") from None
    if isinstance(data, dict):
        data = data.get("decisions")
    if not isinstance(data, list):
        raise DecisionsError(f"{source} needs a decisions list")
    if len(data) > _MAX_ENTRIES:
        raise DecisionsError(f"{source} has more than {_MAX_ENTRIES} decisions")
    entries = [clean_entry(item, f"{source} entry {index + 1}") for index, item in enumerate(data)]
    return merge_decisions(entries, [])


def render_decisions(entries: list[dict]) -> str:
    ordered = sorted(entries, key=entry_key)
    return json.dumps({"version": 2, "decisions": ordered}, indent=2) + "\n"


def load_decisions(path: Path) -> list[dict]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise DecisionsError(
            f"{path.name} is not UTF-8 text. Save it as UTF-8 (PowerShell: Set-Content -Encoding utf8)."
        ) from None
    except OSError as exc:
        raise DecisionsError(f"Could not read decisions file {path}: {exc.strerror or exc}") from None
    return parse_decisions(text, str(path.name if path.name == DECISIONS_FILE else path))


def resolve_decisions(root: Path | None, override: Path | None = None) -> tuple[list[dict], str | None]:
    """The decisions a scan uses, and where they came from. Raises DecisionsError."""
    if override is not None:
        return load_decisions(Path(override)), str(override)
    if root is not None:
        repo = Path(root) / DECISIONS_FILE
        if repo.is_file():
            return load_decisions(repo), DECISIONS_FILE
    return [], None


def expired(entry: dict, today: date | None = None) -> bool:
    """An entry is good through its expiry date."""
    text = entry.get("expires")
    if not text:
        return False
    return (today or date.today()) > date.fromisoformat(text)


def line_decision(ecosystem: str, name: str, line: str, decisions: list[dict] | None) -> dict | None:
    """The decision for one line. One with no line covers every line of the package."""
    fallback = None
    for entry in decisions or ():
        if entry["ecosystem"] != ecosystem or entry["name"] != name:
            continue
        if entry.get("line") == line:
            return entry
        if not entry.get("line"):
            fallback = entry
    return fallback


def _status(entry: dict, covered: bool, versions: set[str], today: date | None) -> str:
    if not covered:
        return "new-advisory"
    if entry["decision"] == "accept":
        if expired(entry, today):
            return "expired"
        if entry.get("version") and versions and versions != {entry["version"]}:
            return "stale-version"
    return "active"


def line_status(entry: dict, line, today: date | None = None) -> str:
    """The status of a decision against a triage.Line."""
    if not line.findings:
        return "resolved"
    ids = set(entry["ids"])
    covered = all(ids & finding_ids(finding) for finding in line.findings.values())
    versions = {package.version or "" for package in line.packages}
    return _status(entry, covered, versions, today)


def match(package, finding, decisions: list[dict] | None, today: date | None = None) -> dict | None:
    """The decision on this finding's line, with its status for this finding, or None."""
    if not decisions:
        return None
    entry = line_decision(package.ecosystem, package.name, line_of(package.version, package.ecosystem), decisions)
    if entry is None:
        return None
    covered = bool(set(entry["ids"]) & finding_ids(finding))
    status = _status(entry, covered, {package.version or ""}, today)
    return {**entry, "status": status, "expired": status == "expired"}


def accepted(found: dict | None) -> bool:
    return bool(found) and found["decision"] == "accept" and found["status"] == "active"


_STATUS_TEXT = {
    "expired": "accept expired {expires}",
    "stale-version": "accepted for {version}, re-confirm",
    "new-advisory": "new advisory since the {decision} decision",
    "resolved": "resolved",
}


def describe(found: dict) -> str:
    """`accepted until 2027-01-31 (sam)`, `override to 3.1.4 planned (sam)`, `accept expired 2026-10-01`."""
    owner = f" ({found['owner']})" if found.get("owner") else ""
    status = found.get("status", "active")
    if status in _STATUS_TEXT:
        return _STATUS_TEXT[status].format(**{"expires": "", "version": "", **found}) + owner
    if found["decision"] == "accept":
        if found.get("expires"):
            return f"accepted until {found['expires']}{owner}"
        return f"accepted, no expiry{owner}"
    target = f" to {found['target']}" if found.get("target") else ""
    planned = f"{found['decision']}{target} planned{owner}"
    if found.get("expires"):
        planned += f", due {found['expires']}"
    return planned


def save_to_folder(root: Path, payload: dict) -> list[dict]:
    """Write one decision into root's decisions file, merged with what is on disk now.

    payload's decision empty removes the line's decision. Raises DecisionsError.
    """
    root = Path(root)
    if not root.is_dir():
        raise DecisionsError(f"Not a folder: {root}")
    path = root / DECISIONS_FILE
    current = load_decisions(path) if path.is_file() else []
    updated = _apply(current, payload)
    path.write_text(render_decisions(updated), encoding="utf-8")
    return updated


def _apply(current: list[dict], payload: dict) -> list[dict]:
    if not isinstance(payload, dict):
        raise DecisionsError("A decision must be an object")
    remove = not payload.get("decision")
    entry = clean_entry({**payload, "decision": payload.get("decision") or "accept"})
    if not remove and not entry.get("decided"):
        entry["decided"] = date.today().isoformat()
    kept = [item for item in current if entry_key(item) != entry_key(entry)]
    if not remove:
        kept.append(entry)
    return kept


# The page's local draft copy, for targets it cannot write to.

def default_local_path() -> Path:
    return default_cache_dir() / "decisions.json"


def _legacy_ignores(path: Path) -> list[dict]:
    """The old ignore list, read as accepts with no expiry."""
    try:
        data = json.loads((path.parent / "ignore.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    found: list[dict] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        try:
            found.append(clean_entry({**item, "decision": "accept"}))
        except DecisionsError:
            continue
    return merge_decisions(found, [])


def read_local(path: Path | None = None) -> list[dict]:
    path = default_local_path() if path is None else path
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return _legacy_ignores(path)
    try:
        return parse_decisions(text, "local decisions")
    except DecisionsError:
        return []


def set_local(payload: dict, path: Path | None = None) -> list[dict] | None:
    """Save one decision in the local draft, or remove it when payload's decision is empty. None when invalid."""
    path = default_local_path() if path is None else path
    try:
        updated = _apply(read_local(path), payload)
    except DecisionsError:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_decisions(updated), encoding="utf-8")
    return updated
