from __future__ import annotations

from pathlib import Path

import pytest

from app.config import Settings
from app.scanning.sandbox import (
    container_user, docker_command, gitleaks_spec, local_command, osv_spec, prepare_code_dir, semgrep_spec,
)

ISOLATION_FLAGS = [
    "--network none",
    "--read-only",
    "--cap-drop ALL",
    "--security-opt no-new-privileges",
    f"--user {container_user()}",
    "--memory 1g",
    "--memory-swap 1g",
    "--cpus 1",
    "--pids-limit 256",
    "--rm",
]


@pytest.mark.parametrize("spec", [semgrep_spec(), gitleaks_spec(), osv_spec()], ids=lambda s: s.tool)
def test_every_tool_runs_isolated(tmp_path, spec):
    cmd = docker_command(Settings(), spec, tmp_path / "src", tmp_path / "out", "cr-scan-test")
    joined = " ".join(cmd)
    for flag in ISOLATION_FLAGS:
        assert flag in joined, flag
    src_mount = next(a for a in cmd if "target=/src" in a)
    assert src_mount.endswith(",readonly")
    # the image is fixed by settings, never chosen by the upload
    assert Settings().scanner_image in cmd
    assert cmd[cmd.index(Settings().scanner_image) + 1] == spec.tool


def test_osv_database_mounted_read_only(tmp_path):
    cmd = docker_command(Settings(), osv_spec(), tmp_path / "src", tmp_path / "out", "x")
    db_mount = next(a for a in cmd if "target=/osv-db" in a)
    assert db_mount.endswith(",readonly")
    assert "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db" in cmd
    # no other tool gets the database
    assert not any("osv-db" in a for a in docker_command(Settings(), semgrep_spec(), tmp_path, tmp_path, "x"))


def test_tools_cannot_be_switched_off_by_the_upload():
    assert "--ignore-gitleaks-allow" in gitleaks_spec().args
    assert "--no-git-ignore" in semgrep_spec().args
    assert "--no-ignore" in osv_spec().args
    assert "--offline" in osv_spec().args
    assert "--metrics=off" in semgrep_spec().args


def test_local_command_swaps_container_paths(tmp_path):
    s = Settings(semgrep_bin="sg", osv_scanner_bin="osv", rules_dir=Path("R"), osv_db_dir=Path("DB"))
    cmd, env = local_command(s, semgrep_spec(), tmp_path)
    assert cmd[0] == "sg" and "R" in cmd and str(tmp_path / "semgrep.json") in cmd
    assert not any(a.startswith(("/rules", "/out")) for a in cmd)
    cmd, env = local_command(s, osv_spec(), tmp_path)
    assert cmd[0] == "osv" and env == {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "DB"}


def test_uploaded_scanner_config_files_are_removed(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in [".semgrepignore", ".gitleaks.toml", ".gitleaksignore", "osv-scanner.toml"]:
        (tmp_path / name).write_text("*\n")
        (tmp_path / "sub" / name).write_text("*\n")
    prepare_code_dir(tmp_path)
    remaining = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert remaining == [".semgrepignore"]  # only our own
    assert "Written by CodeRakshak" in (tmp_path / ".semgrepignore").read_text()
