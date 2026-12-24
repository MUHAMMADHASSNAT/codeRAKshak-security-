"""Run all scanners on one extracted code folder and merge their results.

Policy when a tool fails:
- Semgrep (code analysis) is the core of the scan: if it fails, the whole scan fails.
- Gitleaks or OSV-Scanner failing does not fail the scan, but a note says plainly what was NOT
  checked, so a missing result is never shown as "safe".
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from app.config import Settings
from app.scanning import normalize
from app.scanning.normalize import Finding
from app.scanning.sandbox import (
    ScanError, gitleaks_spec, osv_spec, prepare_code_dir, read_json_report, run_tool, semgrep_spec,
    tool_version,
)

log = logging.getLogger("coderakshak.pipeline")

SKIP_DIRS = {"node_modules", "vendor", "bower_components", ".git"}
NODE_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
PHP_LOCKFILES = {"composer.lock"}
OSV_OK_CODES = {0, 1, 128}  # 0 = nothing found, 1 = vulnerabilities found, 128 = no packages


@dataclass
class PipelineResult:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    tool_versions: dict = field(default_factory=dict)
    files_scanned: int = 0
    scanner_errors: int = 0
    duration_ms: int = 0


def _project_files(code_dir: Path) -> set[str]:
    names: set[str] = set()
    for p in code_dir.rglob("*"):
        if p.is_file() and not (SKIP_DIRS & set(p.relative_to(code_dir).parts[:-1])):
            names.add(p.name)
    return names


def dependency_notes(code_dir: Path) -> list[str]:
    names = _project_files(code_dir)
    notes = []
    if "package.json" in names and not (names & NODE_LOCKFILES):
        notes.append(
            "Found package.json but no package-lock.json, yarn.lock or pnpm-lock.yaml, so Node.js "
            "dependencies could NOT be checked for known vulnerabilities."
        )
    if "composer.json" in names and not (names & PHP_LOCKFILES):
        notes.append(
            "Found composer.json but no composer.lock, so PHP dependencies could NOT be checked "
            "for known vulnerabilities."
        )
    if not ({"package.json", "composer.json"} & names) and not (names & (NODE_LOCKFILES | PHP_LOCKFILES)):
        notes.append("No package files (package.json, composer.json) were found, so there were no "
                     "third-party dependencies to check.")
    return notes


def _osv_db_date(settings: Settings) -> str | None:
    """When the offline vulnerability database was downloaded (written by fetch_osv_db.py)."""
    import json

    f = settings.osv_db_dir / "DOWNLOADED.json"
    try:
        return json.loads(f.read_text(encoding="utf-8")).get("downloaded_at")
    except (OSError, ValueError):
        return None


def _rules_commit(settings: Settings) -> str | None:
    f = settings.rules_dir / "vendor" / "COMMIT"
    return f.read_text(encoding="utf-8").strip() if f.exists() else None


def run_all(settings: Settings, code_dir: Path, out_dir: Path) -> PipelineResult:
    prepare_code_dir(code_dir)
    durations: dict[str, int] = {}
    notes = dependency_notes(code_dir)

    # 1. Semgrep (required)
    run = run_tool(settings, semgrep_spec(), code_dir, out_dir)
    durations["semgrep"] = run.duration_ms
    sg = read_json_report(out_dir / "semgrep.json", "Semgrep", run)
    raw = normalize.semgrep_raw(sg, code_dir)
    versions = {"semgrep": sg.get("version"), "rules": _rules_commit(settings)}

    # 2. Gitleaks (optional)
    secrets: set[str] = set()
    try:
        run = run_tool(settings, gitleaks_spec(), code_dir, out_dir)
        durations["gitleaks"] = run.duration_ms
        report = read_json_report(out_dir / "gitleaks.json", "Gitleaks", run)
        found, secrets = normalize.gitleaks_raw(report if isinstance(report, list) else [], code_dir)
        raw.extend(found)
        versions["gitleaks"] = tool_version(settings, "gitleaks")
    except ScanError as exc:
        log.warning("gitleaks failed: %s", exc)
        notes.append(f"The secret scanner (Gitleaks) failed, so hardcoded secrets were NOT checked: {exc}")

    # 3. OSV-Scanner (optional)
    try:
        run = run_tool(settings, osv_spec(), code_dir, out_dir)
        durations["osv-scanner"] = run.duration_ms
        if run.returncode not in OSV_OK_CODES:
            raise ScanError(f"exit code {run.returncode}. {(run.stderr or '').strip()[-300:]}")
        report_path = out_dir / "osv.json"
        report = read_json_report(report_path, "OSV-Scanner", run) if report_path.exists() else {"results": []}
        raw.extend(normalize.osv_raw(report if isinstance(report, dict) else {}, code_dir))
        versions["osv-scanner"] = tool_version(settings, "osv-scanner")
        versions["osv_db_downloaded_at"] = _osv_db_date(settings)
    except ScanError as exc:
        log.warning("osv-scanner failed: %s", exc)
        notes.append(f"The dependency scanner (OSV-Scanner) failed, so vulnerable dependencies were NOT checked: {exc}")

    # Mask secrets everywhere BEFORE anything is stored or fingerprinted.
    normalize.mask_secrets(raw, secrets)
    secrets.clear()
    findings = normalize.dedupe(raw)

    versions["durations_ms"] = durations
    scanned = [p for p in sg.get("paths", {}).get("scanned", [])
               if p.replace("\\", "/").rsplit("/", 1)[-1] != ".semgrepignore"]  # our own file
    return PipelineResult(
        findings=findings, notes=notes, tool_versions=versions, files_scanned=len(scanned),
        scanner_errors=len(sg.get("errors", [])), duration_ms=sum(durations.values()),
    )
