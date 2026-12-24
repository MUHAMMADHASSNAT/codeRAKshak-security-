"""Uses real Semgrep 1.190.0 output (tests/fixtures/semgrep_vulnapp.json) from scanning
tests/fixtures/vulnapp with the pinned rules."""
from __future__ import annotations

import json
from pathlib import Path

from app.scanning import normalize

FIX = Path(__file__).parent / "fixtures"


def findings():
    report = json.loads((FIX / "semgrep_vulnapp.json").read_text(encoding="utf-8"))
    return normalize.from_semgrep(report, FIX / "vulnapp")


def by(fs, path, line, category):
    return [f for f in fs if f.file_path == path and f.start_line == line and f.category == category]


def test_clean_rule_id():
    assert normalize.clean_rule_id("D.Project.x.scanner-image.rules.vendor.php.lang.a-b") == "php.lang.a-b"
    assert normalize.clean_rule_id("rules.vendor.javascript.x") == "javascript.x"
    assert normalize.clean_rule_id("rules.custom.php.csrf") == "custom.php.csrf"
    assert normalize.clean_rule_id("something.else") == "something.else"


def test_categories_found_in_fixture():
    cats = {f.category for f in findings()}
    assert {"sql_injection", "xss", "path_traversal", "missing_csrf", "code_injection", "weak_crypto"} <= cats


def test_sql_injection_is_critical_with_snippet():
    [f] = by(findings(), "login.php", 6, "sql_injection")
    assert f.severity == "critical"
    assert f.cwe == "CWE-89"
    assert "mysqli_query" in f.snippet
    assert f.rule_ids == ["php.lang.security.injection.tainted-sql-string"]


def test_duplicates_on_same_line_are_merged():
    fs = findings()
    [xss] = by(fs, "server.js", 8, "xss")
    assert sorted(xss.rule_ids) == [
        "javascript.express.security.audit.xss.direct-response-write",
        "javascript.express.security.injection.raw-html-format",
    ]
    [ev] = by(fs, "server.js", 17, "code_injection")
    assert len(ev.rule_ids) == 2
    assert ev.severity == "critical"  # one of the two rules is ERROR level
    # 14 raw results -> 11 after merging
    assert len(fs) == 11


def test_safe_file_has_no_findings():
    assert not [f for f in findings() if f.file_path == "safe.js"]


def test_sorted_by_severity():
    order = [normalize.SEVERITY_ORDER[f.severity] for f in findings()]
    assert order == sorted(order, reverse=True)


def test_fingerprint_ignores_line_numbers_and_whitespace():
    a = normalize.fingerprint("xss", "a.js", "res.send(x)")
    assert a == normalize.fingerprint("xss", "a.js", "  res.send(x)  ")
    assert a != normalize.fingerprint("xss", "b.js", "res.send(x)")


def test_snippet_cannot_escape_code_dir(tmp_path):
    (tmp_path / "code").mkdir()
    (tmp_path / "secret.txt").write_text("top secret")
    assert normalize.read_snippet(tmp_path / "code", "../secret.txt", 1, 1) == ""


def test_password_rule_maps_to_weak_password_hashing():
    assert normalize.categorize(328, "php.lang.security.md5-used-as-password") == "weak_password_hashing"
    assert normalize.categorize(328, "php.lang.security.weak-crypto") == "weak_crypto"
