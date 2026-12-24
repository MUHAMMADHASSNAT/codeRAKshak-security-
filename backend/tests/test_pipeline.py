"""Tool-failure policy of the scan pipeline. run_tool is replaced so that each 'tool' writes a
real recorded report (see test_secrets_deps.py for where the reports come from) or fails."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from app.config import Settings
from app.scanning import pipeline
from app.scanning.sandbox import ScanError, ToolRun

FIX = Path(__file__).parent / "fixtures"
REPORTS = {"semgrep": "semgrep_vulnapp.json", "gitleaks": "gitleaks_secrets_deps.json",
           "osv-scanner": "osv_secrets_deps.json"}
OUT_NAMES = {"semgrep": "semgrep.json", "gitleaks": "gitleaks.json", "osv-scanner": "osv.json"}


@pytest.fixture
def code(tmp_path):
    d = tmp_path / "src"
    shutil.copytree(FIX / "secrets_deps", d)
    for f in (FIX / "vulnapp").iterdir():
        shutil.copy(f, d / f.name)
    return d


def fake_tools(monkeypatch, failing=(), exit_codes=None):
    exit_codes = exit_codes or {}

    def run_tool(settings, spec, code_dir, out_dir):
        if spec.tool in failing:
            raise ScanError(f"{spec.tool} exploded")
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIX / REPORTS[spec.tool], out_dir / OUT_NAMES[spec.tool])
        return ToolRun(spec.tool, exit_codes.get(spec.tool, 0), "", "", 10)

    monkeypatch.setattr(pipeline, "run_tool", run_tool)
    monkeypatch.setattr(pipeline, "tool_version", lambda s, t: "test")


def test_all_tools_merged(monkeypatch, code, tmp_path):
    fake_tools(monkeypatch, exit_codes={"osv-scanner": 1})
    r = pipeline.run_all(Settings(), code, tmp_path / "out")
    tools = {f.tool for f in r.findings}
    assert {"semgrep", "gitleaks", "osv-scanner"} <= tools
    assert sum(f.category == "vulnerable_dependency" for f in r.findings) == 2
    assert sum(f.category == "hardcoded_secret" for f in r.findings) == 2
    assert r.notes == []
    assert r.tool_versions["durations_ms"] == {"semgrep": 10, "gitleaks": 10, "osv-scanner": 10}
    assert r.duration_ms == 30
    # the uploaded .gitleaks.toml was removed before the tools ran
    assert not (code / ".gitleaks.toml").exists()


def test_semgrep_failure_fails_the_scan(monkeypatch, code, tmp_path):
    fake_tools(monkeypatch, failing={"semgrep"})
    with pytest.raises(ScanError, match="semgrep exploded"):
        pipeline.run_all(Settings(), code, tmp_path / "out")


@pytest.mark.parametrize("tool,words", [("gitleaks", "secrets were NOT checked"),
                                        ("osv-scanner", "dependencies were NOT checked")])
def test_optional_tool_failure_becomes_a_note(monkeypatch, code, tmp_path, tool, words):
    fake_tools(monkeypatch, failing={tool})
    r = pipeline.run_all(Settings(), code, tmp_path / "out")
    assert any(words in n for n in r.notes)
    assert r.findings  # the other tools' results are kept


def test_osv_unexpected_exit_code_is_a_failure(monkeypatch, code, tmp_path):
    fake_tools(monkeypatch, exit_codes={"osv-scanner": 127})
    r = pipeline.run_all(Settings(), code, tmp_path / "out")
    assert any("exit code 127" in n for n in r.notes)
    assert not any(f.category == "vulnerable_dependency" for f in r.findings)
