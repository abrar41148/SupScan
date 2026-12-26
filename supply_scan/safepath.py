"""Relative paths that are safe to create under a folder we own.

Paths come from the browser (a picked folder) or from a cloned repository's
tree. On Windows a segment like `C:..` or `D:x` switches drive or climbs out
of the folder even though it is not `..`, so every segment is checked, and
the joined path is resolved and must stay inside the folder.
"""

from __future__ import annotations

import os
from pathlib import Path

_WINDOWS_BAD = set('<>:"|?*') | {chr(code) for code in range(32)}
_RESERVED = {"con", "prn", "aux", "nul"} | {f"com{n}" for n in range(1, 10)} | {f"lpt{n}" for n in range(1, 10)}


def safe_parts(relpath: str, windows: bool | None = None) -> list[str] | None:
    """The segments of relpath when it is safe to create under a folder, else None.

    Backslashes count as separators. windows=None means "the platform we run
    on"; the page passes True so a picked folder is judged the same everywhere.
    """
    if not isinstance(relpath, str):
        return None
    windows = (os.name == "nt") if windows is None else windows
    text = relpath.replace("\\", "/").strip()
    if not text or text.startswith("/"):
        return None
    parts = [part for part in text.split("/") if part]
    if not parts:
        return None
    for part in parts:
        if part in (".", ".."):
            return None
        if windows:
            if any(char in _WINDOWS_BAD for char in part):
                return None
            if part.endswith((".", " ")):
                return None
            if part.split(".", 1)[0].lower() in _RESERVED:
                return None
    return parts


def contained_path(root: Path, parts: list[str]) -> Path | None:
    """root joined with parts, or None when the result would leave root."""
    dest = root.joinpath(*parts)
    try:
        base = root.resolve()
        resolved = dest.resolve()
    except OSError:
        return None
    if resolved == base or not resolved.is_relative_to(base):
        return None
    return dest
