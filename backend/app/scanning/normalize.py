"""Turn scanner output into CodeRakshak's common finding format.

Rules are documented in docs/severity-and-categories.md. Keep the two in step.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

SNIPPET_MAX_LINES = 10
SNIPPET_MAX_CHARS = 2000

# CWE number -> category. The first eight are the categories the project must cover.
CWE_CATEGORY: dict[int, str] = {
    89: "sql_injection", 564: "sql_injection", 943: "sql_injection",
    79: "xss", 80: "xss",
    798: "hardcoded_secret", 259: "hardcoded_secret", 321: "hardcoded_secret",
    916: "weak_password_hashing", 759: "weak_password_hashing", 760: "weak_password_hashing",
    327: "weak_crypto", 328: "weak_crypto", 326: "weak_crypto",
    434: "unsafe_file_upload",
    22: "path_traversal", 23: "path_traversal", 73: "path_traversal", 98: "path_traversal",
    352: "missing_csrf",
    1104: "vulnerable_dependency", 937: "vulnerable_dependency", 1035: "vulnerable_dependency",
    78: "command_injection", 77: "command_injection",
    94: "code_injection", 95: "code_injection",
    918: "ssrf",
    502: "insecure_deserialization",
    601: "open_redirect",
}

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
# An ERROR-level finding in these categories can give an attacker the database or the server.
CRITICAL_IF_ERROR = {"sql_injection", "command_injection", "code_injection"}

_CWE_RE = re.compile(r"CWE-(\d+)")
_RULE_RE = re.compile(r"(?:^|\.)rules\.(vendor|custom)\.(.+)$")


@dataclass
class Finding:
    tool: str
    category: str
    cwe: str | None
    severity: str
    file_path: str
    start_line: int
    end_line: int
    message: str
    snippet: str
    rule_ids: list[str] = field(default_factory=list)
    fingerprint: str = ""


def clean_rule_id(check_id: str) -> str:
    """'D.Project.x.scanner-image.rules.vendor.php.lang.y' -> 'php.lang.y'; custom rules keep a prefix."""
    m = _RULE_RE.search(check_id)
    if not m:
        return check_id
    return m.group(2) if m.group(1) == "vendor" else f"custom.{m.group(2)}"


def first_cwe(metadata: dict) -> tuple[str | None, int | None]:
    cwes = metadata.get("cwe") or []
    if isinstance(cwes, str):
        cwes = [cwes]
    for text in cwes:
        m = _CWE_RE.search(str(text))
        if m:
            return f"CWE-{m.group(1)}", int(m.group(1))
    return None, None


def categorize(cwe_num: int | None, rule_id: str) -> str:
    category = CWE_CATEGORY.get(cwe_num or -1, "other")
    # A weak hash used on a password is the more specific, more serious problem.
    if category == "weak_crypto" and "password" in rule_id.lower():
        category = "weak_password_hashing"
    return category


def map_severity(semgrep_severity: str, category: str) -> str:
    sev = SEMGREP_SEVERITY.get(semgrep_severity.upper(), "low")
    if sev == "high" and category in CRITICAL_IF_ERROR:
        sev = "critical"
    return sev


def clean_path(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("/src/"):
        p = p[5:]
    return p


def read_snippet(code_dir: Path, rel_path: str, start: int, end: int) -> str:
    root = code_dir.resolve()
    target = (root / rel_path).resolve()
    if root not in target.parents or not target.is_file():
        return ""
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    end = min(end, start + SNIPPET_MAX_LINES - 1)
    return "\n".join(lines[start - 1 : end])[:SNIPPET_MAX_CHARS]


def fingerprint(category: str, file_path: str, snippet: str) -> str:
    """Stable across line shifts: based on the code text, not the line number."""
    normalized = " ".join(snippet.split())
    raw = f"{category}\x1f{file_path}\x1f{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def from_semgrep(report: dict, code_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for r in report.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule_id = clean_rule_id(r.get("check_id", "unknown"))
        cwe, cwe_num = first_cwe(meta)
        category = categorize(cwe_num, rule_id)
        path = clean_path(r.get("path", ""))
        start = int(r.get("start", {}).get("line", 1))
        end = int(r.get("end", {}).get("line", start))
        findings.append(
            Finding(
                tool="semgrep",
                category=category,
                cwe=cwe,
                severity=map_severity(extra.get("severity", "INFO"), category),
                file_path=path,
                start_line=start,
                end_line=end,
                message=str(extra.get("message", "")).strip(),
                snippet=read_snippet(code_dir, path, start, end),
                rule_ids=[rule_id],
            )
        )
    return dedupe(findings)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings of the same category that start on the same line of the same file."""
    merged: dict[tuple[str, str, int], Finding] = {}
    for f in findings:
        key = (f.category, f.file_path, f.start_line)
        cur = merged.get(key)
        if cur is None:
            merged[key] = f
            continue
        for rid in f.rule_ids:
            if rid not in cur.rule_ids:
                cur.rule_ids.append(rid)
        cur.end_line = max(cur.end_line, f.end_line)
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[cur.severity]:
            cur.severity, cur.message, cur.cwe = f.severity, f.message, f.cwe or cur.cwe
    out = sorted(
        merged.values(),
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file_path, f.start_line),
    )
    for f in out:
        f.fingerprint = fingerprint(f.category, f.file_path, f.snippet)
    return out
