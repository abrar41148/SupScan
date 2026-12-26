"""Local page that runs a scan. Bind to 127.0.0.1 only."""

from __future__ import annotations

import argparse
import json
import re
import socket
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from supply_scan.acquire import (
    AcquireError,
    delete_tree,
    is_git_url,
    list_remote_branches,
    normalize_target,
    short_acquire_error,
)
from supply_scan.compare import compare_reports
from supply_scan.markdown import render_markdown
from supply_scan.report import exit_code, finding_fails, snapshot_from_report
from supply_scan.triage import CHANGE_KINDS, OUTCOMES, TREE, conflicts, triage
from supply_scan.inventory import is_scan_manifest_relpath
from supply_scan.locate import find_folder
from supply_scan.decisions import (
    DECISIONS_FILE,
    KINDS,
    DecisionsError,
    clean_entry,
    entry_key,
    merge_decisions,
    read_local,
    render_decisions,
    save_to_folder,
    set_local,
)
from supply_scan.match import MatchError
from supply_scan.prefs import read_prefs, update_prefs
from supply_scan.run import MAX_BATCH_TARGETS, TargetSpec, run_batch, run_scan, run_tree
from supply_scan.safepath import contained_path, safe_parts
from supply_scan.scans import delete_scan, list_scans, load_scan, save_scan, set_pinned

PAGE = Path(__file__).resolve().parent / "gui" / "index.html"
GUI_DIR = PAGE.parent


GUI_ASSET_TYPES = {".css": "text/css; charset=utf-8", ".woff2": "font/woff2"}


def gui_asset(name: str) -> Path | None:
    """Return a stylesheet or font inside gui/ for a request path, or None."""
    if not name.endswith(tuple(GUI_ASSET_TYPES)):
        return None
    candidate = (GUI_DIR / name).resolve()
    if GUI_DIR.resolve() not in candidate.parents or not candidate.is_file():
        return None
    return candidate
MAX_BODY = 1_000_000
MAX_SCAN_BODY = 64_000_000
_MAX_MANIFESTS = 2000
_MAX_MANIFEST_BYTES = 16_000_000
_MAX_FOLDER_BYTES = 48_000_000
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def decisions_response(method: str, payload: dict | None = None) -> tuple[int, dict]:
    """The page's local draft of decisions. decision null removes one."""
    if method == "GET":
        return 200, {"decisions": read_local()}
    if not isinstance(payload, dict):
        return 400, {"error": "The decision request was not JSON."}
    kind = payload.get("decision")
    if kind is not None and kind not in KINDS:
        return 400, {"error": f"A decision is one of {', '.join(KINDS)}."}
    try:
        clean_entry({**payload, "decision": kind or "accept"})
    except DecisionsError as exc:
        return 400, {"error": str(exc).removeprefix("decision: ").capitalize()}
    updated = set_local(payload)
    if updated is None:
        return 400, {"error": "A decision needs an ecosystem, name, and advisory id."}
    return 200, {"decisions": updated}


def _local_folder(target: object) -> Path | None:
    """A scan target this server may write a decisions file into: a folder that exists here."""
    if not isinstance(target, str) or not target.strip() or is_git_url(target.strip()):
        return None
    folder = Path(target.strip())
    return folder if folder.is_dir() else None


def decisions_save_response(payload: dict | None) -> tuple[int, dict]:
    """Write one line's decision into the scanned folder's file, merged with what is on disk now."""
    if not isinstance(payload, dict):
        return 400, {"error": "The decision request was not JSON."}
    folder = _local_folder(payload.get("folder"))
    if folder is None:
        return 400, {"error": "Only a local folder can be written to. Use Export decisions instead."}
    entry = {key: value for key, value in payload.items() if key != "folder"}
    try:
        updated = save_to_folder(folder, entry)
    except DecisionsError as exc:
        return 400, {"error": str(exc).removeprefix("decision: ").capitalize()}
    return 200, {"decisions": updated, "saved_to": str(folder / DECISIONS_FILE)}


def triage_response(payload: dict | None) -> tuple[int, dict]:
    """Lines, statuses and exit code for a report, with its decisions replaced by the ones sent.

    Drafts (the page's local copy) are shown but never change the exit code.
    """
    report = payload.get("report") if isinstance(payload, dict) else None
    if not isinstance(report, dict) or not isinstance(report.get("packages"), list):
        return 400, {"error": "That is not a supply-scan report."}
    snapshot = snapshot_from_report(report)
    strict = bool(payload.get("strict"))
    repo = snapshot.decisions
    if isinstance(payload.get("decisions"), list):
        try:
            repo = merge_decisions([clean_entry(item) for item in payload["decisions"]], [])
        except DecisionsError as exc:
            return 400, {"error": str(exc)}
    drafts = [] if _local_folder(report.get("target")) else read_local()
    shown = merge_decisions(repo, drafts)
    draft_keys = {entry_key(entry) for entry in drafts}
    rows = triage(
        snapshot.packages, shown, keep=lambda package, finding: finding_fails(package, finding, strict),
    )
    for row in rows:
        if row.get("decision") and entry_key(row["decision"]) in draft_keys:
            row["decision"]["draft"] = True
    return 200, {
        "triage": rows,
        "decisions": repo,
        "exit_code": exit_code(snapshot.packages, strict, decisions=repo),
        "conflicts": conflicts(rows),
        "writable": _local_folder(report.get("target")) is not None,
    }


def decisions_export_response(payload: dict | None) -> tuple[int, dict]:
    """A supply-scan-decisions.json for the repo: the report's repo decisions plus the local draft."""
    report = payload.get("report") if isinstance(payload, dict) else None
    repo = snapshot_from_report(report).decisions if isinstance(report, dict) else []
    merged = merge_decisions(repo, read_local())
    return 200, {"filename": DECISIONS_FILE, "text": render_decisions(merged), "count": len(merged)}


def compare_response(payload: dict | None) -> tuple[int, dict]:
    if not isinstance(payload, dict):
        return 400, {"error": "Pick two saved scans."}
    current = load_scan(str(payload.get("current") or ""))
    previous = load_scan(str(payload.get("previous") or ""))
    if current is None or previous is None:
        return 400, {"error": "Pick two saved scans."}
    return 200, compare_reports(current, previous)


def markdown_response(payload: dict | None) -> tuple[int, dict]:
    report = payload.get("report") if isinstance(payload, dict) else None
    if not isinstance(report, dict) or not isinstance(report.get("packages"), list):
        return 400, {"error": "That is not a supply-scan report."}
    snapshot = snapshot_from_report(report)
    strict = bool(payload.get("strict"))
    recorded = report.get("exit_code")
    if recorded in (0, 1):
        # a report keeps its own exit code, so pick the rule that reproduces it
        for candidate in (False, True):
            if exit_code(snapshot.packages, candidate, decisions=snapshot.decisions) == recorded:
                strict = candidate
                break
    return 200, {"markdown": render_markdown(snapshot, strict=strict)}


def delete_response(payload: dict | None) -> tuple[int, dict]:
    scan_id = str(payload.get("id") or "") if isinstance(payload, dict) else ""
    if not delete_scan(scan_id):
        return 404, {"error": "That scan was not saved."}
    return 200, {"scans": list_scans()}


def pin_response(payload: dict | None) -> tuple[int, dict]:
    if not isinstance(payload, dict) or not isinstance(payload.get("pinned"), bool):
        return 400, {"error": "Say whether the scan is pinned."}
    if not set_pinned(str(payload.get("id") or ""), payload["pinned"]):
        return 404, {"error": "That scan was not saved."}
    return 200, {"scans": list_scans()}


def _branch_list_error(message: str) -> str:
    text = message.strip()
    if not text:
        return "Could not list branches."
    lower = text.lower()
    if "repository not found" in lower:
        return "Repository not found."
    if "timed out" in lower:
        return "Listing branches timed out."
    if "authentication failed" in lower or "permission denied" in lower:
        return "Could not authenticate to the remote."
    if "could not resolve host" in lower:
        return "Could not reach the host."
    if "invalid" in lower and "repository" in lower:
        return "Not a git repository."
    first = next((line.strip() for line in text.splitlines() if line.strip()), text)
    if len(first) > 72:
        return first[:72] + "…"
    return first


def _git_token_from_payload(payload: dict | None) -> str | None:
    if not isinstance(payload, dict):
        return None
    token = payload.get("git_token")
    if isinstance(token, str) and token.strip():
        return token.strip()
    return None


def branches_response(payload: dict | None) -> tuple[int, dict]:
    if not isinstance(payload, dict):
        return 400, {"error": "Enter a git URL."}
    target = payload.get("target")
    target = normalize_target(target) if isinstance(target, str) else ""
    if not is_git_url(target):
        return 400, {"error": "Enter a git URL to list branches."}
    try:
        branches, default = list_remote_branches(target, _git_token_from_payload(payload))
    except AcquireError as exc:
        return 400, {"error": _branch_list_error(str(exc))}
    return 200, {"branches": branches, "default": default}


def locate_response(payload: dict, finder=find_folder) -> tuple[int, dict]:
    name = payload.get("name") if isinstance(payload, dict) else None
    files = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(name, str) or not name.strip() or name != Path(name).name or chr(0) in name:
        return 400, {"error": "Send the folder name."}
    manifests: list[tuple[str, int]] = []
    for item in files if isinstance(files, list) else []:
        if not isinstance(item, dict):
            continue
        relative = _manifest_path(item.get("path"))
        size = item.get("size")
        if relative is not None and isinstance(size, int) and size >= 0:
            manifests.append((relative.as_posix(), size))
        if len(manifests) >= 40:
            break
    found = finder(name.strip(), manifests)
    return 200, {"paths": [str(path) for path in found[:5]]}


def _manifest_path(value: object) -> Path | None:
    """A relative lockfile path. Anything that could leave the temp folder is dropped."""
    if not isinstance(value, str):
        return None
    parts = safe_parts(value, windows=True)
    if parts is None:
        return None
    if parts == [DECISIONS_FILE]:
        return Path(DECISIONS_FILE)
    if not is_scan_manifest_relpath("/".join(parts)):
        return None
    return Path(*parts)


_NETWORK_PATH_ERROR = "Network paths can't be scanned from the page. Use the command line."


def _network_path(target: str) -> bool:
    """A UNC, //host or device path. Opening one can send the Windows login to that host."""
    text = target.strip()
    if len(text) > 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    return text.replace("\\", "/").startswith("//")


def _picked_label(value: object) -> str:
    if not isinstance(value, str):
        return "folder"
    text = value.strip()
    if not text or any(char in text for char in "\\/\0\r\n"):
        return "folder"
    return text


def _picked_branch(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(char in text for char in "\0\r\n"):
        return None
    return text


def _picked_commit(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not _COMMIT_RE.fullmatch(text):
        return None
    return text


def _picked_folder(payload: dict, on_progress=None) -> tuple[int, dict]:
    """Scan the lockfiles the browser read from its own folder window.

    A dialog opened by this process is a separate Python window, and Cancel
    was opening that window again. The browser already has a folder window.
    """
    files = payload.get("files")
    if not isinstance(files, list):
        return 400, {"error": "That folder could not be read."}
    root = Path(tempfile.mkdtemp(prefix="supply-scan-folder-"))
    try:
        written = 0
        total = 0
        for item in files:
            if not isinstance(item, dict):
                continue
            relative = _manifest_path(item.get("path"))
            text = item.get("text")
            if relative is None or not isinstance(text, str):
                continue
            raw = text.encode("utf-8")
            if len(raw) > _MAX_MANIFEST_BYTES:
                return 400, {"error": "That folder is too large to scan."}
            total += len(raw)
            written += 1
            if total > _MAX_FOLDER_BYTES or written > _MAX_MANIFESTS:
                return 400, {"error": "That folder is too large to scan."}
            dest = contained_path(root, list(relative.parts))
            if dest is None:
                return 400, {"error": "That folder could not be read."}
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        try:
            return 200, run_tree(
                root,
                _picked_label(payload.get("target")),
                _picked_branch(payload.get("branch")),
                _picked_commit(payload.get("commit")),
                bool(payload.get("strict")),
                use_cache=True,
                on_progress=on_progress,
            )
        except (AcquireError, MatchError, DecisionsError) as exc:
            return 400, {"error": str(exc)}
    finally:
        delete_tree(root)


def _parse_target_specs(payload: dict) -> tuple[list[TargetSpec] | None, str | None]:
    raw = payload.get("targets")
    if raw is None:
        return None, None
    if not isinstance(raw, list) or not raw:
        return None, "Add at least one target."
    if len(raw) > MAX_BATCH_TARGETS:
        return None, f"At most {MAX_BATCH_TARGETS} targets are allowed."
    specs: list[TargetSpec] = []
    for item in raw:
        if not isinstance(item, dict):
            return None, "Each target must list a git URL or local directory."
        target = item.get("target")
        if not isinstance(target, str) or not target.strip():
            return None, "Each target needs a git URL or local directory."
        if _network_path(target):
            return None, _NETWORK_PATH_ERROR
        branch = item.get("branch")
        if isinstance(branch, str) and branch.strip():
            branch = branch.strip()
        else:
            branch = None
        row_token = item.get("git_token")
        if isinstance(row_token, str) and row_token.strip():
            row_token = row_token.strip()
        else:
            row_token = None
        specs.append(TargetSpec(target.strip(), branch, row_token))
    return specs, None


def batch_scan_response(payload: dict, on_progress=None) -> tuple[int, dict]:
    specs, error = _parse_target_specs(payload)
    if error:
        return 400, {"error": error}
    assert specs is not None
    strict = bool(payload.get("strict"))
    shared_token = _git_token_from_payload(payload)
    if shared_token:
        specs = [
            TargetSpec(
                spec.target,
                spec.branch,
                spec.git_token or shared_token,
            )
            for spec in specs
        ]
    try:
        status, reports, _snapshots = run_batch(
            specs,
            strict=strict,
            use_cache=True,
            on_progress=on_progress,
        )
    except ValueError as exc:
        return 400, {"error": str(exc)}
    return 200, {"exit_code": status, "reports": reports}


def scan_response(payload: dict, on_progress=None) -> tuple[int, dict]:
    if isinstance(payload, dict) and "files" in payload:
        return _picked_folder(payload, on_progress)
    if isinstance(payload, dict) and "targets" in payload:
        return batch_scan_response(payload, on_progress)
    target = payload.get("target")
    target = target.strip() if isinstance(target, str) else ""
    if not target:
        return 400, {"error": "Enter a git URL or a local directory."}
    if _network_path(target):
        return 400, {"error": _NETWORK_PATH_ERROR}
    branch = payload.get("branch")
    if not isinstance(branch, str) or not branch.strip():
        branch = None
    else:
        branch = branch.strip()
    strict = bool(payload.get("strict"))
    git_token = _git_token_from_payload(payload)
    try:
        return 200, run_scan(
            target,
            branch,
            strict,
            git_token=git_token,
            use_cache=True,
            on_progress=on_progress,
        )
    except AcquireError as exc:
        raw = str(exc)
        body: dict = {"error": short_acquire_error(raw)}
        if body["error"] != raw.strip():
            body["error_detail"] = raw
        return 400, body
    except (MatchError, DecisionsError) as exc:
        return 400, {"error": str(exc)}


def _local_hosts(port: int) -> set[str]:
    return {f"127.0.0.1:{port}", f"localhost:{port}"}


def request_allowed(method: str, headers, port: int) -> tuple[int, str] | None:
    """None when the request comes from this page. Otherwise the status and message to send.

    Host stops DNS rebinding. Origin and a JSON content type stop other sites
    from posting: a cross-site JSON post needs a CORS preflight, which this
    server never grants.
    """
    hosts = _local_hosts(port)
    if (headers.get("Host") or "").strip().lower() not in hosts:
        return 403, "This page only answers on 127.0.0.1."
    if method != "POST":
        return None
    origin = headers.get("Origin")
    if origin is not None and origin.strip().lower() not in {f"http://{host}" for host in hosts}:
        return 403, "This page only answers its own requests."
    content_type = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return 415, "Send the request as JSON."
    return None


class Handler(BaseHTTPRequestHandler):
    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")

    def do_GET(self) -> None:
        refused = request_allowed("GET", self.headers, self.server.server_address[1])
        if refused:
            self._send(refused[0], {"error": refused[1]})
            return
        path = self.path.split("?", 1)[0]
        if path == "/triage/tree":
            self._send(200, {"tree": TREE, "outcomes": OUTCOMES, "change_kinds": CHANGE_KINDS})
            return
        if path == "/decisions":
            status, payload = decisions_response("GET")
            self._send(status, payload)
            return
        if path == "/prefs":
            self._send(200, {"prefs": read_prefs()})
            return
        if path == "/scans":
            self._send(200, {"scans": list_scans()})
            return
        if path.startswith("/scans/"):
            report = load_scan(path.removeprefix("/scans/"))
            if report is None:
                self._send(404, {"error": "That scan was not saved."})
            else:
                self._send(200, report)
            return
        content_type = "text/html; charset=utf-8"
        cache = "no-store"
        if path.startswith("/gui/"):
            asset = gui_asset(path.removeprefix("/gui/"))
            if asset is None:
                self.send_error(404)
                return
            body = asset.read_bytes()
            content_type = GUI_ASSET_TYPES[asset.suffix]
            cache = "public, max-age=86400" if asset.suffix == ".woff2" else "no-store"
        elif path in ("/", "/index.html"):
            body = PAGE.read_bytes()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        refused = request_allowed("POST", self.headers, self.server.server_address[1])
        if refused:
            self.close_connection = True
            self._send(refused[0], {"error": refused[1]})
            return
        path = self.path.split("?", 1)[0]
        if path not in (
            "/scan", "/scan/batch", "/decisions", "/decisions/export", "/decisions/save", "/triage",
            "/compare", "/branches",
            "/locate-folder", "/scans/delete", "/scans/pin", "/prefs", "/report/markdown",
        ):
            self.send_error(404)
            return
        large = ("/scan", "/scan/batch", "/report/markdown", "/decisions/export", "/triage")
        payload, error = self._read_json(MAX_SCAN_BODY if path in large else MAX_BODY)
        if error is not None:
            self._send(400, {"error": error})
            return
        if path == "/decisions":
            status, body = decisions_response("POST", payload)
        elif path == "/decisions/save":
            status, body = decisions_save_response(payload)
        elif path == "/triage":
            status, body = triage_response(payload)
        elif path == "/decisions/export":
            status, body = decisions_export_response(payload)
        elif path == "/branches":
            status, body = branches_response(payload)
        elif path == "/locate-folder":
            status, body = locate_response(payload)
        elif path == "/compare":
            status, body = compare_response(payload)
        elif path == "/report/markdown":
            status, body = markdown_response(payload)
        elif path == "/prefs":
            status, body = 200, {"prefs": update_prefs(payload)}
        elif path == "/scans/delete":
            status, body = delete_response(payload)
        elif path == "/scans/pin":
            status, body = pin_response(payload)
        elif path == "/scan/batch":
            if not isinstance(payload, dict) or "targets" not in payload:
                self._send(400, {"error": "Send targets with target and optional branch."})
                return
            accept = self.headers.get("Accept", "")
            if "application/x-ndjson" in accept:
                self._stream_scan(payload)
                return
            status, body = scan_response(payload)
            if status == 200:
                body = self._save_batch(body)
        else:
            accept = self.headers.get("Accept", "")
            if "application/x-ndjson" in accept:
                self._stream_scan(payload)
                return
            status, body = scan_response(payload)
            if status == 200 and "reports" in body:
                body = self._save_batch(body)
            elif status == 200:
                saved = save_scan(body)
                body = dict(body)
                body["scan_id"] = saved["id"]
        self._send(status, body)

    def _save_batch(self, body: dict) -> dict:
        saved_rows = []
        for report in body.get("reports") or []:
            if not isinstance(report, dict):
                continue
            saved = save_scan(dict(report))
            row = dict(report)
            row["scan_id"] = saved["id"]
            saved_rows.append(row)
        return {
            "exit_code": body.get("exit_code", 0),
            "reports": saved_rows,
        }

    def _stream_scan(self, payload: dict) -> None:
        """Chunked progress events, then one result. Each event is written to the socket as it happens."""
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.close_connection = True
        self.protocol_version = "HTTP/1.1"
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.flush()
        except OSError:
            return
        failed = False
        lock = threading.Lock()

        def send(obj: dict) -> None:
            nonlocal failed
            if failed:
                return
            raw = (json.dumps(obj) + "\n").encode("utf-8")
            packet = f"{len(raw):x}\r\n".encode("ascii") + raw + b"\r\n"
            with lock:
                if failed:
                    return
                try:
                    self.connection.sendall(packet)
                except OSError:
                    failed = True

        def send_tail() -> None:
            if failed:
                return
            try:
                self.connection.sendall(b"0\r\n\r\n")
            except OSError:
                return

        try:
            status, body = scan_response(payload, on_progress=lambda event: send({"event": "progress", **event}))
        except Exception:
            send({"event": "result", "ok": False, "error": "The scan failed."})
            send_tail()
            return
        if status != 200:
            result = {"event": "result", "ok": False, "error": body.get("error") or "The scan failed."}
            if body.get("error_detail"):
                result["error_detail"] = body["error_detail"]
            send(result)
            send_tail()
            return
        if "reports" in body:
            try:
                batch = self._save_batch(body)
            except Exception:
                send({"event": "result", "ok": False, "error": "The scan could not be saved."})
                send_tail()
                return
            send({
                "event": "result",
                "ok": True,
                "exit_code": batch.get("exit_code", 0),
                "reports": batch.get("reports") or [],
            })
            send_tail()
            return
        try:
            saved = save_scan(body)
        except Exception:
            send({"event": "result", "ok": False, "error": "The scan could not be saved."})
            send_tail()
            return
        report = dict(body)
        report["scan_id"] = saved["id"]
        send({"event": "result", "ok": True, "report": report})
        send_tail()

    def _read_json(self, limit: int = MAX_BODY) -> tuple[dict | None, str | None]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > limit:
            return None, "The request was too large."
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "The request was not JSON."
        if not isinstance(payload, dict):
            return None, "The request was not JSON."
        return payload, None

    def _send(self, status: int, payload: dict) -> None:
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="supply-scan-serve", description="Open the supply-scan page.")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    class LocalServer(ThreadingHTTPServer):
        # Windows treats SO_REUSEADDR as "share this port". The default
        # ThreadingHTTPServer flag let old servers keep the port, so a scan
        # could still hit a process that blocked Git credentials.
        allow_reuse_address = False

    server = LocalServer(("127.0.0.1", args.port), Handler)
    print(f"supply-scan page at http://127.0.0.1:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
