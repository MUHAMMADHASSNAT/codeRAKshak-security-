"""Run the scanners (Semgrep, Gitleaks, OSV-Scanner) on extracted code.

docker mode (the real one): a fresh container per tool with no network, a read-only root
filesystem, all Linux capabilities dropped, no privilege escalation, a non-root user, and CPU,
memory, process and time limits. The code is mounted read-only. Only /out is writable. The OSV
vulnerability database is mounted read-only.

hosted mode (for hosts that cannot start containers, such as a Hugging Face Space): the tools
run as child processes inside the server's own container, with memory, CPU-time and file-size
limits, a clean environment (no server secrets), their own process group (killed on timeout),
and OSV in --offline mode. There is no per-scan network block, so it is weaker than docker mode
and every scan is labelled "hosted".

local-dev mode: runs the tools directly on this machine. They only read the code (they never run
it), but this is NOT isolated, so every scan made this way is labelled "local-dev".
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app.config import Settings

SEMGREP_ARGS = [
    "scan",
    "--json",
    "--metrics=off",
    "--disable-version-check",
    "--quiet",
    # We write our own .semgrepignore into the code folder (see prepare_code_dir), and we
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

# Files that let a project switch scanner checks off. Uploaded copies are deleted before scanning.
SCANNER_CONFIG_FILES = {".semgrepignore", ".gitleaks.toml", ".gitleaksignore", "osv-scanner.toml"}


class ScanError(Exception):
    pass


@dataclass
class ToolRun:
    tool: str
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


@dataclass
class ToolSpec:
    """How to run one tool. `args` use the container paths /src (code) and /out (reports)."""

    tool: str
    args: list[str]
    env: dict[str, str] = field(default_factory=dict)
    needs_osv_db: bool = False


def prepare_code_dir(code_dir: Path) -> None:
    for name in SCANNER_CONFIG_FILES:
        for existing in code_dir.rglob(name):
            if existing.is_file() or existing.is_symlink():
                existing.unlink()
    (code_dir / ".semgrepignore").write_text(SEMGREPIGNORE, encoding="utf-8")


def semgrep_spec() -> ToolSpec:
    return ToolSpec("semgrep", [*SEMGREP_ARGS, "--config", "/rules", "--output", "/out/semgrep.json", "."])


def gitleaks_spec() -> ToolSpec:
    # No --redact: the job needs the secret value to mask it in code snippets. The report lives
    # only in the temporary work folder, which is deleted after the scan; secrets are never stored.
    return ToolSpec("gitleaks", [
        "dir", ".", "--report-format", "json", "--report-path", "/out/gitleaks.json",
        "--no-banner", "--no-color", "--exit-code", "0", "--log-level", "warn",
        # A "gitleaks:allow" comment in the uploaded code must not hide a secret: comments in
        # scanned code are data, never instructions to our tools.
        "--ignore-gitleaks-allow",
    ])


def osv_spec() -> ToolSpec:
    return ToolSpec(
        "osv-scanner",
        ["scan", "source", "--recursive", "--offline", "--no-ignore", "--allow-no-lockfiles",
         "--format", "json", "--output-file", "/out/osv.json", "."],
        env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/osv-db"},
        needs_osv_db=True,
    )


def container_user() -> str:
    """Run as the API's own (non-root) uid on Linux, so the tool can write its report into the
    bind-mounted /out folder that this process created. Never root."""
    if hasattr(os, "getuid") and os.getuid() != 0:
        return f"{os.getuid()}:{os.getgid()}"
    return "10001:10001"


def docker_command(settings: Settings, spec: ToolSpec, code_dir: Path, out_dir: Path, name: str) -> list[str]:
    cmd = [
        settings.docker_bin, "run", "--rm",
        "--name", name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", container_user(),
        "--memory", settings.scan_memory,
        "--memory-swap", settings.scan_memory,
        "--cpus", settings.scan_cpus,
        "--pids-limit", str(settings.scan_pids),
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
        "--env", "HOME=/tmp",
        "--mount", f"type=bind,source={code_dir.resolve()},target=/src,readonly",
        "--mount", f"type=bind,source={out_dir.resolve()},target=/out",
    ]
    if spec.needs_osv_db:
        cmd += ["--mount", f"type=bind,source={settings.osv_db_dir.resolve()},target=/osv-db,readonly"]
    for k, v in spec.env.items():
        cmd += ["--env", f"{k}={v}"]
    cmd += ["--workdir", "/src", settings.scanner_image, spec.tool, *spec.args]
    return cmd


def _local_bin(settings: Settings, tool: str) -> str:
    return {"semgrep": settings.semgrep_bin, "gitleaks": settings.gitleaks_bin,
            "osv-scanner": settings.osv_scanner_bin}[tool]


def local_command(settings: Settings, spec: ToolSpec, out_dir: Path) -> tuple[list[str], dict[str, str]]:
    """Same arguments as in the container, with the container paths swapped for real ones."""
    swap = {"/rules": str(settings.rules_dir), "/osv-db": str(settings.osv_db_dir)}
    args = []
    for a in spec.args:
        if a.startswith("/out/"):
            a = str(out_dir / a.removeprefix("/out/"))
        args.append(swap.get(a, a))
    env = {k: swap.get(v, v) for k, v in spec.env.items()}
    return [_local_bin(settings, spec.tool), *args], env


def parse_size(text: str) -> int:
    """'1g' / '512m' / '1024k' / '123' -> bytes (docker's --memory format)."""
    m = re.fullmatch(r"\s*(\d+)\s*([kmg]?)b?\s*", text.lower())
    if not m:
        raise ValueError(f"Bad size: {text!r}")
    return int(m.group(1)) * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[m.group(2)]


FILE_SIZE_LIMIT = 512 * 1024 * 1024  # largest file a scanner may write (its JSON report)


def hosted_env(extra: dict[str, str]) -> dict[str, str]:
    """Only what the tools need. The server's own variables (database URL, keys) are not passed."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
           "LANG": "C.UTF-8", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    return {**env, **extra}


def hosted_limits(settings: Settings):
    """preexec_fn for hosted mode (POSIX only): resource limits applied in the child process."""
    import resource

    mem = parse_size(settings.scan_memory)
    cpu = settings.scan_timeout_s + 5

    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_SIZE_LIMIT, FILE_SIZE_LIMIT))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


def run_tool(settings: Settings, spec: ToolSpec, code_dir: Path, out_dir: Path) -> ToolRun:
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"cr-scan-{uuid.uuid4().hex[:12]}"
    extra: dict = {}
    if settings.sandbox_mode == "docker":
        cmd, cwd, env = docker_command(settings, spec, code_dir, out_dir, name), None, None
    elif settings.sandbox_mode == "hosted":
        cmd, extra_env = local_command(settings, spec, out_dir)
        cwd, env = code_dir, hosted_env(extra_env)
        extra = {"preexec_fn": hosted_limits(settings), "start_new_session": True}
    else:
        cmd, extra_env = local_command(settings, spec, out_dir)
        cwd, env = code_dir, {**os.environ, **extra_env}

    start = time.monotonic()
    try:
        if settings.sandbox_mode == "hosted":
            proc = _run_in_group(cmd, cwd, env, settings.scan_timeout_s, **extra)
        else:
            proc = subprocess.run(
                cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=settings.scan_timeout_s,
            )
    except subprocess.TimeoutExpired as exc:
        if settings.sandbox_mode == "docker":
            subprocess.run([settings.docker_bin, "kill", name], capture_output=True)
        raise ScanError(f"{spec.tool} stopped after the {settings.scan_timeout_s}s time limit.") from exc
    except FileNotFoundError as exc:
        prog = settings.docker_bin if settings.sandbox_mode == "docker" else cmd[0]
        raise ScanError(f"Scanner program not found: {prog}") from exc
    return ToolRun(spec.tool, proc.returncode, proc.stdout, proc.stderr, int((time.monotonic() - start) * 1000))


def _run_in_group(cmd, cwd, env, timeout, **popen_extra) -> subprocess.CompletedProcess:
    """Like subprocess.run, but on timeout the whole process group is killed (semgrep starts
    helper processes that would otherwise keep running)."""
    import signal

    with subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace", **popen_extra) as p:
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                p.kill()
            p.communicate()
            raise
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def read_json_report(path: Path, tool: str, run: ToolRun) -> dict | list:
    if not path.exists():
        tail = (run.stderr or run.stdout or "").strip()[-400:]
        raise ScanError(f"{tool} produced no report (exit code {run.returncode}). {tail}")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise ScanError(f"{tool} wrote an empty report (exit code {run.returncode}).")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanError(f"{tool} report is not valid JSON.") from exc


@lru_cache(maxsize=16)
def _tool_version_cached(mode: str, image: str, binary: str, tool: str, docker_bin: str) -> str | None:
    args = {"gitleaks": ["version"], "osv-scanner": ["--version"]}[tool]
    cmd = ([docker_bin, "run", "--rm", "--network", "none", image, tool, *args]
           if mode == "docker" else [binary, *args])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    first = out.splitlines()[0] if out else ""
    return first.split()[-1] if first else None


def tool_version(settings: Settings, tool: str) -> str | None:
    """Version of Gitleaks / OSV-Scanner (Semgrep reports its own version in its JSON)."""
    return _tool_version_cached(settings.sandbox_mode, settings.scanner_image, _local_bin(settings, tool),
                                tool, settings.docker_bin)
