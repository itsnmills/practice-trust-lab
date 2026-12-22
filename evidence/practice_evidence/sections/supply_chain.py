"""Supply chain: look for known-bad npm packages in lockfiles on the endpoints.

Two scanners can produce this section:

* The built-in check (default). It reads ``package-lock.json`` files under the
  endpoint home folders and compares each pinned version with ``KNOWN_BAD`` below.
  It needs no extra tools.
* Bumblebee (optional). If a checkout is found at ``BUMBLEBEE_DIR``, the section
  uses its catalogs instead. See the README.

The built-in list is short on purpose. It is a teaching list, not a threat feed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..config import BUMBLEBEE_DIR, EVIDENCE_DIR, LAB_ROOT, SCAN_ROOTS
from ..models import Finding, dump_findings
from ..runner import ERROR_PREFIX, sh

BIN = BUMBLEBEE_DIR / "bin" / "bumblebee"
CATALOGS = BUMBLEBEE_DIR / "catalogs" / "vendor" / "bumblebee"

# (package, version) -> what it is. Each line is checked against a primary source.
KNOWN_BAD: dict[tuple[str, str], str] = {
    ("node-ipc", "10.1.1"): (
        "node-ipc 10.1.1: 2022 protestware release that overwrote files on machines "
        "geolocated to Russia or Belarus (CVE-2022-23812, GHSA-97m3-w2cp-4xx6)"
    ),
    ("node-ipc", "10.1.2"): (
        "node-ipc 10.1.2: 2022 protestware release, same payload as 10.1.1 (CVE-2022-23812, GHSA-97m3-w2cp-4xx6)"
    ),
}

LOCKFILE = "package-lock.json"
MAX_LOCKFILE_BYTES = 5_000_000


def map_severity(raw: str) -> str:
    return "high" if raw in ("critical", "high") else ("medium" if raw == "medium" else "low")


def _relative(raw: Any, lab_root: str) -> Any:
    """Strip the lab root so generated artifacts never carry an absolute host path."""
    if isinstance(raw, str) and raw.startswith(lab_root):
        return raw[len(lab_root) :].lstrip("/")
    return raw


def _bad_finding(
    package: str, version: str, ecosystem: str, project: str, source_file: str, catalog: Any, severity: str = "high"
) -> Finding:
    return Finding(
        severity,
        f"Known-compromised package {package}@{version} ({ecosystem}) in {project}",
        rule_id="SUPPLY-KNOWN-BAD-PACKAGE",
        subject=package,
        extra={
            "package": package,
            "version": version,
            "ecosystem": ecosystem,
            "catalog": catalog,
            "project": project,
            "source_file": source_file,
        },
    )


def parse_findings(raw: str, lab_root: str = str(LAB_ROOT)) -> list[Finding]:
    """Turn Bumblebee JSONL output into findings."""
    out = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict) or rec.get("record_type") != "finding":
            continue
        out.append(
            _bad_finding(
                str(rec.get("package_name")),
                str(rec.get("version")),
                str(rec.get("ecosystem")),
                _relative(rec.get("project_path") or "", lab_root),
                _relative(rec.get("source_file"), lab_root),
                rec.get("catalog_name"),
                severity=map_severity(rec.get("severity", "medium")),
            )
        )
    return out


def _locked_versions(lock: dict[str, Any]) -> set[tuple[str, str]]:
    """Every (name, version) pinned in a package-lock.json, v1 or v2/v3."""
    found: set[tuple[str, str]] = set()
    for path, meta in (lock.get("packages") or {}).items():
        if not path or not isinstance(meta, dict) or "version" not in meta:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        found.add((name, str(meta["version"])))

    def walk(deps: Any) -> None:
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if isinstance(meta, dict):
                if "version" in meta:
                    found.add((name, str(meta["version"])))
                walk(meta.get("dependencies"))

    walk(lock.get("dependencies"))
    return found


def scan_lockfiles(roots: list[Path], lab_root: str = str(LAB_ROOT), unread: list[str] | None = None) -> list[Finding]:
    """Built-in scan: find lockfiles under each root and flag pins that are in KNOWN_BAD.

    A lockfile that is too large, unreadable or not a JSON object is not checked, and
    neither is a folder that is missing or cannot be opened. The relative path and the
    reason are appended to ``unread`` so the caller can report the gap instead of a
    clean result.
    """
    findings: list[Finding] = []

    def folder_error(exc: OSError) -> None:
        if unread is not None:
            reason = "folder missing" if isinstance(exc, FileNotFoundError) else "folder unreadable"
            unread.append(f"{_relative(str(exc.filename), lab_root)} ({reason})")

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, onerror=folder_error):
            dirnames[:] = sorted(d for d in dirnames if d != "node_modules")
            if LOCKFILE not in filenames:
                continue
            lockfile = Path(dirpath) / LOCKFILE
            rel = _relative(str(lockfile), lab_root)
            try:
                if lockfile.stat().st_size > MAX_LOCKFILE_BYTES:
                    if unread is not None:
                        unread.append(f"{rel} (too large)")
                    continue
                lock = json.loads(lockfile.read_text(encoding="utf-8"))
            except OSError:
                if unread is not None:
                    unread.append(f"{rel} (unreadable)")
                continue
            except ValueError:
                if unread is not None:
                    unread.append(f"{rel} (invalid JSON)")
                continue
            if not isinstance(lock, dict):
                if unread is not None:
                    unread.append(f"{rel} (not a JSON object)")
                continue
            project = _relative(dirpath, lab_root)
            for name, version in sorted(_locked_versions(lock)):
                catalog = KNOWN_BAD.get((name, version))
                if catalog:
                    findings.append(_bad_finding(name, version, "npm", project, rel, catalog))
    return findings


def skipped(detail: str | None = None, scanner: str = "builtin-lockfile") -> dict[str, Any]:
    return {"scanner": scanner, "status": "skipped", "findings": [], "detail": detail}


def _collect_bumblebee(timeout: int) -> dict[str, Any]:
    catalog_files = [p for p in CATALOGS.glob("*.json") if p.name != "sync-manifest.json"]
    if not catalog_files:
        return skipped("no exposure catalogs found", scanner="bumblebee")
    merged = EVIDENCE_DIR / ".catalogs"
    merged.mkdir(exist_ok=True)
    for stale in merged.glob("*.json"):
        stale.unlink()
    for cat in sorted(catalog_files):
        (merged / cat.name).symlink_to(cat)
    cmd = [str(BIN), "scan", "--findings-only", "--max-duration", "90s"]
    for root in SCAN_ROOTS:
        if root.exists():
            cmd += ["--root", str(root)]
    cmd += ["--exposure-catalog", str(merged)]
    raw = sh(cmd, timeout=timeout)
    if raw.startswith(ERROR_PREFIX):
        return {**skipped(raw[:200], scanner="bumblebee"), "status": "error"}
    return {
        "scanner": "bumblebee",
        "status": "complete",
        "detail": None,
        "findings": dump_findings(parse_findings(raw)),
    }


def collect_builtin(roots: list[Path], lab_root: str = str(LAB_ROOT)) -> dict[str, Any]:
    """Run the built-in lockfile scan. Anything it could not check makes the status "error"."""
    unread: list[str] = []
    findings = dump_findings(scan_lockfiles(roots, lab_root, unread))
    detail = None
    if unread:
        shown = ", ".join(unread[:5]) + (f", and {len(unread) - 5} more" if len(unread) > 5 else "")
        detail = f"{len(unread)} path(s) not checked: {shown}"
    return {
        "scanner": "builtin-lockfile",
        "status": "error" if unread else "complete",
        "detail": detail,
        "findings": findings,
    }


def collect(timeout: int = 180) -> dict[str, Any]:
    if BIN.exists():
        return _collect_bumblebee(timeout)
    return collect_builtin(SCAN_ROOTS)
