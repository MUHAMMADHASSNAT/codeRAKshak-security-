"""CodeRakshak's own Semgrep rules (scanner-image/rules/custom) against a small labelled corpus.

Corpus: tests/fixtures/rules_corpus/{php,js}/. A file name says what it is:
  <kind>_..._bad.*  must be flagged with the category of <kind>
  <kind>_..._ok.*   must NOT be flagged by our custom rules
kind: csrf -> missing_csrf, hash -> weak_password_hashing, upload -> unsafe_file_upload,
      path -> path_traversal (our rule covers PHP file functions; JS and PHP include() are
      covered by the vendor rules, checked in the full-pipeline test).

Semgrep skips files that git does not track when the folder is inside a git repository, so
the corpus is always copied to a temporary folder outside the repository first.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from app.config import PROJECT_DIR, Settings
from app.scanning import normalize, pipeline
from tests.conftest import semgrep_bin

CORPUS = Path(__file__).parent / "fixtures" / "rules_corpus"
CUSTOM = PROJECT_DIR / "scanner-image" / "rules" / "custom"
KIND_CATEGORY = {"csrf": "missing_csrf", "hash": "weak_password_hashing",
                 "upload": "unsafe_file_upload", "path": "path_traversal"}


def corpus_files() -> list[Path]:
    return sorted(p for p in CORPUS.rglob("*") if p.is_file())


def label(p: Path) -> tuple[str, bool]:
    """('csrf', True) for csrf_isset_bad.php."""
    kind = p.stem.split("_", 1)[0]
    return KIND_CATEGORY[kind], p.stem.endswith("_bad")


def rules() -> list[dict]:
    out = []
    for f in sorted(CUSTOM.glob("*.yaml")):
        out.extend(yaml.safe_load(f.read_text(encoding="utf-8"))["rules"])
    return out


# ---- fast checks (no Semgrep needed) ---------------------------------------------------------

def test_corpus_is_labelled_and_balanced():
    files = corpus_files()
    assert len(files) >= 30
    for p in files:
        assert p.stem.endswith(("_bad", "_ok")), p.name
        label(p)  # raises KeyError for an unknown kind
    for lang in ("php", "js"):
        for category in ("missing_csrf", "weak_password_hashing", "unsafe_file_upload", "path_traversal"):
            labels = [label(p)[1] for p in files if p.parent.name == lang and label(p)[0] == category]
            assert True in labels and False in labels, (lang, category)


def test_every_custom_rule_maps_to_a_required_category():
    ids = set()
    for r in rules():
        assert r["id"] not in ids
        ids.add(r["id"])
        assert r["severity"] in {"ERROR", "WARNING", "INFO"}
        assert len(r["message"]) > 80, r["id"]  # explains the problem and the fix
        cwe, num = normalize.first_cwe(r["metadata"])
        assert cwe, r["id"]
        category = normalize.categorize(num, normalize.clean_rule_id(f"rules.custom.{r['id']}"))
        assert category in {"missing_csrf", "weak_password_hashing", "unsafe_file_upload",
                            "path_traversal"}, r["id"]
    assert len(ids) == 8


def test_generic_weak_hash_on_a_password_line_is_folded_in():
    def f(category, tool, rule):
        return normalize.Finding(tool=tool, category=category, cwe=None, severity="medium",
                                 file_path="a.php", start_line=3, end_line=3, message=rule,
                                 snippet="md5($password)", rule_ids=[rule])
    merged = normalize.dedupe([f("weak_crypto", "semgrep", "php.lang.security.weak-crypto"),
                               f("weak_password_hashing", "semgrep", "custom.php-weak-password-hash")])
    assert len(merged) == 1
    assert merged[0].category == "weak_password_hashing"
    assert merged[0].rule_ids == ["php.lang.security.weak-crypto", "custom.php-weak-password-hash"]
    # Elsewhere a weak hash stays a weak hash.
    other = f("weak_crypto", "semgrep", "php.lang.security.weak-crypto")
    other.start_line = 9
    assert normalize.dedupe([other])[0].category == "weak_crypto"


# ---- real Semgrep ----------------------------------------------------------------------------

def run_semgrep(config: Path, target: Path) -> dict:
    out = target.parent / "out.json"
    subprocess.run(
        [semgrep_bin(), "scan", "--metrics=off", "--no-git-ignore", "--disable-version-check",
         "--config", str(config), "--json", "--output", str(out), "--quiet", "."],
        cwd=target, check=True, timeout=600, env={**__import__("os").environ, "PYTHONUTF8": "1"},
    )
    return json.loads(out.read_text(encoding="utf-8"))


@pytest.mark.slow
@pytest.mark.skipif(semgrep_bin() is None, reason="Semgrep is not installed")
def test_custom_rules_on_corpus(tmp_path):
    target = tmp_path / "corpus"
    shutil.copytree(CORPUS, target)
    report = run_semgrep(CUSTOM, target)
    assert report["errors"] == []

    found: dict[str, set[str]] = {}
    for r in report["results"]:
        rel = normalize.clean_path(r["path"])
        _, num = normalize.first_cwe(r["extra"]["metadata"])
        found.setdefault(rel, set()).add(normalize.categorize(num, r["check_id"]))

    for p in corpus_files():
        rel = p.relative_to(CORPUS).as_posix()
        category, bad = label(p)
        if category == "path_traversal" and (p.parent.name == "js" or "include" in p.stem):
            assert rel not in found, f"{rel}: left to the vendor rules"
        elif bad:
            assert found.get(rel) == {category}, f"{rel}: expected {category}, got {found.get(rel)}"
        else:
            assert rel not in found, f"{rel}: false positive {found[rel]}"


@pytest.mark.slow
@pytest.mark.skipif(semgrep_bin() is None, reason="Semgrep is not installed")
def test_full_pipeline_catches_every_bad_file(tmp_path, monkeypatch):
    """Vendor + custom rules through the real pipeline (Semgrep only; the corpus has no secrets
    or packages). Every _bad file must be caught. The vendor rules still flag some _ok files;
    those are printed, not asserted, and are measured in the evaluation instead."""
    monkeypatch.setenv("CR_SANDBOX_MODE", "local-dev")
    monkeypatch.setenv("CR_SEMGREP_BIN", semgrep_bin())
    code = tmp_path / "src"
    shutil.copytree(CORPUS, code)
    settings = Settings()
    monkeypatch.setattr(pipeline, "gitleaks_spec", lambda: (_ for _ in ()).throw(
        pipeline.ScanError("skipped in this test")))
    monkeypatch.setattr(pipeline, "osv_spec", lambda: (_ for _ in ()).throw(
        pipeline.ScanError("skipped in this test")))
    result = pipeline.run_all(settings, code, tmp_path / "out")

    by_file: dict[str, set[str]] = {}
    for f in result.findings:
        by_file.setdefault(f.file_path, set()).add(f.category)
    for p in corpus_files():
        rel = p.relative_to(CORPUS).as_posix()
        category, bad = label(p)
        if bad:
            assert category in by_file.get(rel, set()), f"{rel}: {category} not found ({by_file.get(rel)})"
        elif category in by_file.get(rel, set()):
            print(f"vendor false positive: {rel} {category}")
    # Never two findings of the same category on the same line.
    keys = [(f.file_path, f.start_line, f.category) for f in result.findings]
    assert len(keys) == len(set(keys))
