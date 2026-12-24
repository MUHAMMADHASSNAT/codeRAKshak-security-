"""Run Semgrep on extracted code.

docker mode (the real one): a fresh container per scan with no network, a read-only root
filesystem, all Linux capabilities dropped, no privilege escalation, a non-root user, and CPU,
memory, process and time limits. The code is mounted read-only. Only /out is writable.

local-dev mode: runs Semgrep directly on this machine. Semgrep only parses the code (it never
runs it), but this is NOT isolated, so every scan made this way is labelled "local-dev".
"""
from __future__ import annotations

import json
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.config import Settings

SEMGREP_ARGS = [
    "scan",
    "--json",
    "--metrics=off",
    "--disable-version-check",
    "--quiet",
    # We write our own .semgrepignore into the code folder (see write_semgrepignore), and we
    # do not let git decide which files are scanned.
    "--no-git-ignore",
]

# Our ignore list. Any .semgrepignore inside the upload is deleted first, so uploaded code
# cannot hide files from the scan.
SEMGREPIGNORE = """\
# Written by CodeRakshak. Third-party packages are checked by the dependency scanner instead.
node_modules/
vendor/
bower_components/
.git/
*.min.js
"""


class ScanError(Exception):
    pass


@dataclass
class SemgrepRun:
    report: dict
    duration_ms: int
    mode: str


def write_semgrepignore(code_dir: Path) -> None:
    for existing in code_dir.rglob(".semgrepignore"):
        if existing.is_file():
            existing.unlink()
    (code_dir / ".semgrepignore").write_text(SEMGREPIGNORE, encoding="utf-8")


def docker_command(settings: Settings, code_dir: Path, out_dir: Path, name: str) -> list[str]:
    return [
        settings.docker_bin, "run", "--rm",
        "--name", name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "10001:10001",
        "--memory", settings.scan_memory,
        "--memory-swap", settings.scan_memory,
        "--cpus", settings.scan_cpus,
        "--pids-limit", str(settings.scan_pids),
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
        "--env", "HOME=/tmp",
        "--mount", f"type=bind,source={code_dir.resolve()},target=/src,readonly",
        "--mount", f"type=bind,source={out_dir.resolve()},target=/out",
        "--workdir", "/src",
        settings.scanner_image,
        "semgrep", *SEMGREP_ARGS,
        "--config", "/rules",
        "--output", "/out/semgrep.json",
        ".",
    ]


def local_command(settings: Settings, out_dir: Path) -> list[str]:
    return [
        settings.semgrep_bin, *SEMGREP_ARGS,
        "--config", str(settings.rules_dir),
        "--output", str(out_dir / "semgrep.json"),
        ".",
    ]


def run_semgrep(settings: Settings, code_dir: Path, out_dir: Path) -> SemgrepRun:
    write_semgrepignore(code_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"cr-scan-{uuid.uuid4().hex[:12]}"
    if settings.sandbox_mode == "docker":
        cmd = docker_command(settings, code_dir, out_dir, name)
        cwd = None
    else:
        cmd = local_command(settings, out_dir)
        cwd = code_dir

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=settings.scan_timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        if settings.sandbox_mode == "docker":
            subprocess.run([settings.docker_bin, "kill", name], capture_output=True)
        raise ScanError(f"Scan stopped after the {settings.scan_timeout_s}s time limit.") from exc
    except FileNotFoundError as exc:
        tool = settings.docker_bin if settings.sandbox_mode == "docker" else settings.semgrep_bin
        raise ScanError(f"Scanner program not found: {tool}") from exc
    duration_ms = int((time.monotonic() - start) * 1000)

    report_path = out_dir / "semgrep.json"
    if not report_path.exists():
        tail = (proc.stderr or "").strip()[-500:]
        raise ScanError(f"Semgrep produced no report (exit code {proc.returncode}). {tail}")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScanError("Semgrep report is not valid JSON.") from exc
    return SemgrepRun(report=report, duration_ms=duration_ms, mode=settings.sandbox_mode)
