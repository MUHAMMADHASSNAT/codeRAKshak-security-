"""Gitleaks and OSV-Scanner parsing, secret masking and cross-tool merging.

Fixtures are real tool output from scanning tests/fixtures/secrets_deps:
- gitleaks_secrets_deps.json: Gitleaks 8.30.1 (unchanged)
- osv_secrets_deps.json: OSV-Scanner 2.8.1 with the offline OSV database of 2026-12-24. Only the
  absolute lockfile paths were rewritten to the container form /src/<file>.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.scanning import masking, normalize
from app.scanning.normalize import Finding
from app.scanning.pipeline import dependency_notes

FIX = Path(__file__).parent / "fixtures"
CODE = FIX / "secrets_deps"
SECRET_1 = "Zq8Rk3Lm9Vx2Tb7Wn4Ys6Pd1Hc5Jf0"
SECRET_2 = "Hj5Kp2Nq8Wr3Xz6Bc9Df4Gm7Lt1Vs0"


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_gitleaks_findings_and_secrets():
    findings, secrets = normalize.gitleaks_raw(load("gitleaks_secrets_deps.json"), CODE)
    assert secrets == {SECRET_1, SECRET_2}
    assert [(f.file_path, f.start_line, f.category, f.severity, f.cwe) for f in findings] == [
        ("config.php", 4, "hardcoded_secret", "high", "CWE-798"),
        ("config.php", 5, "hardcoded_secret", "high", "CWE-798"),
    ]
    assert findings[0].rule_ids == ["gitleaks/generic-api-key"]


def test_secrets_are_masked_before_storage():
    findings, secrets = normalize.gitleaks_raw(load("gitleaks_secrets_deps.json"), CODE)
    assert SECRET_1 in findings[0].snippet  # raw snippet still has it ...
    normalize.mask_secrets(findings, secrets)
    merged = normalize.dedupe(findings)
    text = json.dumps([f.__dict__ for f in merged])
    assert SECRET_1 not in text and SECRET_2 not in text  # ... but nothing we keep does
    assert masking.MASK in merged[0].snippet
    # the fingerprint is computed from the masked text
    assert merged[0].fingerprint == normalize.fingerprint("hardcoded_secret", "config.php", merged[0].snippet)


def test_masking_helpers():
    assert masking.mask_known("key = 'abcd1234'", {"abcd1234"}) == f"key = '{masking.MASK}'"
    assert masking.mask_known("x", {"ab"}) == "x"  # too short to be treated as a secret
    assert masking.mask_string_literals('$p = "hunter22"; $q = "ab";') == f'$p = "{masking.MASK}"; $q = "ab";'


def test_osv_one_finding_per_package_with_correct_fix():
    findings = normalize.osv_raw(load("osv_secrets_deps.json"), CODE)
    by_pkg = {f.package: f for f in findings}
    assert set(by_pkg) == {"guzzlehttp/guzzle", "lodash"}

    g = by_pkg["guzzlehttp/guzzle"]
    assert (g.file_path, g.package_version, g.category, g.cwe) == ("composer.lock", "7.4.0", "vulnerable_dependency", "CWE-1104")
    assert g.severity == "high"  # highest CVSS in the groups is 8.0
    assert len(g.advisory_ids) == 14  # 13 groups, one of them with two ids
    assert g.fixed_version == "7.15.2"
    assert g.start_line == 4 and '"guzzlehttp/guzzle"' in g.snippet

    lo = by_pkg["lodash"]
    assert (lo.package_version, lo.severity, lo.fixed_version) == ("4.17.15", "high", "4.18.0")
    assert "Command Injection" in lo.message  # describes the most severe advisory
    assert "Upgrade to 4.18.0" in lo.message


def test_fix_for_picks_the_range_containing_the_version():
    vuln = {"affected": [{"package": {"name": "g"}, "ranges": [
        {"events": [{"introduced": "0"}, {"fixed": "6.5.8"}]},
        {"events": [{"introduced": "7.0.0"}, {"fixed": "7.4.5"}]},
    ]}]}
    assert normalize.fix_for(vuln, "g", "7.4.0") == "7.4.5"
    assert normalize.fix_for(vuln, "g", "6.1.0") == "6.5.8"
    assert normalize.fix_for(vuln, "other", "7.4.0") is None


def test_severity_from_cvss_and_malicious_packages():
    assert [normalize.cvss_to_severity(s) for s in (9.8, 7.0, 5.3, 2.0)] == ["critical", "high", "medium", "low"]
    assert normalize._group_severity({"ids": ["MAL-2024-1"]}, []) == "critical"
    assert normalize._group_severity({"ids": ["G"]}, [{"id": "G", "database_specific": {"severity": "MODERATE"}}]) == "medium"


def test_same_line_from_two_tools_is_merged():
    a = Finding("semgrep", "hardcoded_secret", "CWE-798", "medium", "c.php", 4, 4, "m1", "s", ["php.x"])
    b = Finding("gitleaks", "hardcoded_secret", "CWE-798", "high", "c.php", 4, 4, "m2", "s", ["gitleaks/k"])
    [m] = normalize.dedupe([a, b])
    assert m.tool == "gitleaks+semgrep" and m.severity == "high" and m.rule_ids == ["php.x", "gitleaks/k"]


def test_dependency_notes(tmp_path):
    assert "no third-party dependencies" in dependency_notes(tmp_path)[0]
    (tmp_path / "package.json").write_text("{}")
    assert "could NOT be checked" in dependency_notes(tmp_path)[0]
    (tmp_path / "package-lock.json").write_text("{}")
    assert dependency_notes(tmp_path) == []
    (tmp_path / "composer.json").write_text("{}")
    assert "composer.lock" in dependency_notes(tmp_path)[0]
    # files inside node_modules/vendor do not count
    sub = tmp_path / "x"
    sub.mkdir()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "composer.lock").write_text("{}")
    assert "composer.lock" in dependency_notes(tmp_path)[0]
    assert dependency_notes(CODE) == []
