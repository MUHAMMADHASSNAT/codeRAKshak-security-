from __future__ import annotations

from app.config import Settings
from app.scanning.sandbox import docker_command, write_semgrepignore


def test_docker_command_has_isolation_flags(tmp_path):
    cmd = docker_command(Settings(), tmp_path / "src", tmp_path / "out", "cr-scan-test")
    joined = " ".join(cmd)
    for flag in [
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--user 10001:10001",
        "--memory 1g",
        "--memory-swap 1g",
        "--cpus 1",
        "--pids-limit 256",
        "--rm",
        "--metrics=off",
    ]:
        assert flag in joined, flag
    src_mount = next(a for a in cmd if "target=/src" in a)
    assert src_mount.endswith(",readonly")
    # the scanner image is fixed by settings, never chosen by the upload
    assert Settings().scanner_image in cmd


def test_uploaded_semgrepignore_is_replaced(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / ".semgrepignore").write_text("*\n")
    (tmp_path / "sub" / ".semgrepignore").write_text("*.php\n")
    write_semgrepignore(tmp_path)
    assert not (tmp_path / "sub" / ".semgrepignore").exists()
    text = (tmp_path / ".semgrepignore").read_text()
    assert "Written by CodeRakshak" in text and "*\n" not in text.splitlines(keepends=True)[:1]
