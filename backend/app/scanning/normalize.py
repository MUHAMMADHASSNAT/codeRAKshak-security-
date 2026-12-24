"""Turn scanner output into CodeRakshak's common finding format.

Rules are documented in docs/severity-and-categories.md. Keep the two in step.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.scanning import masking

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
    # vulnerable dependencies only
    package: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    advisory_ids: list[str] = field(default_factory=list)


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




def relative_path(path: str, code_dir: Path) -> str:
    """Tool paths may be relative, absolute on this machine, or /src/... inside the container."""
    p = path.replace("\\", "/")
    root = code_dir.resolve().as_posix()
    if p.lower().startswith(root.lower() + "/"):
        p = p[len(root) + 1:]
    return clean_path(p)


# ---- Semgrep --------------------------------------------------------------------------------

def semgrep_raw(report: dict, code_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for r in report.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule_id = clean_rule_id(r.get("check_id", "unknown"))
        cwe, cwe_num = first_cwe(meta)
        category = categorize(cwe_num, rule_id)
        path = relative_path(r.get("path", ""), code_dir)
        start = int(r.get("start", {}).get("line", 1))
        end = int(r.get("end", {}).get("line", start))
        findings.append(Finding(
            tool="semgrep", category=category, cwe=cwe,
            severity=map_severity(extra.get("severity", "INFO"), category),
            file_path=path, start_line=start, end_line=end,
            message=str(extra.get("message", "")).strip(),
            snippet=read_snippet(code_dir, path, start, end), rule_ids=[rule_id],
        ))
    return findings


def from_semgrep(report: dict, code_dir: Path) -> list[Finding]:
    return dedupe(semgrep_raw(report, code_dir))


# ---- Gitleaks -------------------------------------------------------------------------------

def gitleaks_raw(report: list, code_dir: Path) -> tuple[list[Finding], set[str]]:
    """Returns findings and the set of secret values (kept in memory only, for masking)."""
    findings: list[Finding] = []
    secrets: set[str] = set()
    for r in report or []:
        secret = str(r.get("Secret") or "")
        if secret:
            secrets.add(secret)
        path = relative_path(str(r.get("File", "")), code_dir)
        start = int(r.get("StartLine") or 1)
        end = int(r.get("EndLine") or start)
        rule = str(r.get("RuleID") or "secret")
        desc = str(r.get("Description") or "Possible secret").strip()
        findings.append(Finding(
            tool="gitleaks", category="hardcoded_secret", cwe="CWE-798", severity="high",
            file_path=path, start_line=start, end_line=end,
            message=f"{desc}. A secret written in the code can be read by anyone who gets the code: "
                    "move it to an environment variable and change (rotate) it.",
            snippet=read_snippet(code_dir, path, start, end), rule_ids=[f"gitleaks/{rule}"],
        ))
    return findings, secrets


# ---- OSV-Scanner ----------------------------------------------------------------------------

def version_key(v: str) -> tuple:
    """Rough version order (good enough for picking the highest 'fixed' version)."""
    parts = re.split(r"[.\-+]", v.lstrip("v"))
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


def cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


_DB_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def _group_severity(group: dict, vulns: list[dict]) -> str:
    ids = group.get("ids", [])
    if any(str(i).startswith("MAL-") for i in ids):
        return "critical"  # a known malicious package
    try:
        score = float(group.get("max_severity") or "")
        return cvss_to_severity(score)
    except ValueError:
        pass
    best = None
    for v in vulns:
        if v.get("id") in ids:
            s = _DB_SEVERITY.get(str((v.get("database_specific") or {}).get("severity", "")).upper())
            if s and (best is None or SEVERITY_ORDER[s] > SEVERITY_ORDER[best]):
                best = s
    return best or "medium"


def fix_for(vuln: dict, name: str, current: str) -> str | None:
    """The 'fixed' version of the affected range that contains `current`.

    One advisory can list several ranges (e.g. 0 -> 6.5.8 and 7.0.0 -> 7.4.5); for 7.4.0 the right
    answer is 7.4.5, not the smallest fixed version. Falls back to the lowest fixed version above
    `current`.
    """
    cur = version_key(current)
    above: list[str] = []
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name") != name:
            continue
        for rng in aff.get("ranges", []):
            introduced = "0"
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    introduced = str(ev["introduced"])
                elif "fixed" in ev:
                    fixed = str(ev["fixed"])
                    lo_ok = introduced == "0" or version_key(introduced) <= cur
                    if lo_ok and cur < version_key(fixed):
                        return fixed
                    if version_key(fixed) > cur:
                        above.append(fixed)
    return min(above, key=version_key) if above else None


def _locate_package(code_dir: Path, rel_path: str, name: str, version: str) -> tuple[int, str]:
    root = code_dir.resolve()
    target = (root / rel_path).resolve()
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1, ""
    needles = (f'"{name}"', f'/{name}"', f"{name}@", f"'{name}'")
    first_hit = None
    for i, line in enumerate(lines):
        if any(n in line for n in needles):
            first_hit = first_hit if first_hit is not None else i
            window = lines[i : i + 6]
            if any(version in w for w in window):
                end = next(j for j, w in enumerate(window) if version in w)
                return i + 1, "\n".join(window[: end + 1])[:SNIPPET_MAX_CHARS]
    if first_hit is not None:
        return first_hit + 1, lines[first_hit][:SNIPPET_MAX_CHARS]
    return 1, ""


def osv_raw(report: dict, code_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for result in report.get("results", []) or []:
        path = relative_path(str((result.get("source") or {}).get("path", "")), code_dir)
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package") or {}
            name, version = str(info.get("name", "?")), str(info.get("version", "?"))
            vulns = pkg.get("vulnerabilities", []) or []
            groups = pkg.get("groups", []) or [{"ids": [v.get("id")]} for v in vulns]
            if not groups:
                continue
            severity, ids, fixed_per_group = "low", [], []
            example, example_rank = "", -1
            for g in groups:
                gsev = _group_severity(g, vulns)
                if SEVERITY_ORDER[gsev] > SEVERITY_ORDER[severity]:
                    severity = gsev
                gids = [str(i) for i in g.get("ids", [])]
                ids.extend(gids)
                fixes = [f for v in vulns if v.get("id") in gids if (f := fix_for(v, name, version))]
                if fixes:
                    fixed_per_group.append(max(fixes, key=version_key))
                summary = next((str(v.get("summary") or "").strip() for v in vulns if v.get("id") in gids), "")
                if summary and SEVERITY_ORDER[gsev] > example_rank:  # describe the most severe one
                    example, example_rank = summary, SEVERITY_ORDER[gsev]
            fixed = max(fixed_per_group, key=version_key) if fixed_per_group else None
            line, snippet = _locate_package(code_dir, path, name, version)
            n = len(groups)
            message = (
                f"{name} {version} has {n} known vulnerabilit{'y' if n == 1 else 'ies'}"
                + (f" (for example: {example})" if example else "")
                + (f". Upgrade to {fixed} or later." if fixed else ". No fixed version is listed yet.")
            )
            findings.append(Finding(
                tool="osv-scanner", category="vulnerable_dependency", cwe="CWE-1104", severity=severity,
                file_path=path, start_line=line, end_line=line + max(snippet.count("\n"), 0),
                message=message, snippet=snippet, rule_ids=["osv-scanner"],
                package=name, package_version=version, fixed_version=fixed, advisory_ids=ids,
            ))
    return findings


# ---- combining ------------------------------------------------------------------------------

def mask_secrets(findings: list[Finding], secrets: set[str]) -> None:
    for f in findings:
        f.snippet = masking.mask_known(f.snippet, secrets)
        f.message = masking.mask_known(f.message, secrets)
        if f.category == "hardcoded_secret":
            f.snippet = masking.mask_string_literals(f.snippet)


def _key(f: Finding) -> tuple:
    if f.category == "vulnerable_dependency":
        return (f.category, f.file_path, f.package, f.package_version)
    return (f.category, f.file_path, f.start_line)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings of the same category on the same line of the same file (any tool).
    Dependency findings are merged per package and version."""
    # A generic "weak hash" on a line that another rule says hashes a password is the same
    # problem: fold it into the more specific weak_password_hashing finding.
    pw_lines = {(f.file_path, f.start_line) for f in findings if f.category == "weak_password_hashing"}
    for f in findings:
        if f.category == "weak_crypto" and (f.file_path, f.start_line) in pw_lines:
            f.category = "weak_password_hashing"
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = _key(f)
        cur = merged.get(key)
        if cur is None:
            merged[key] = f
            continue
        tools = sorted(set(cur.tool.split("+")) | set(f.tool.split("+")))
        cur.tool = "+".join(tools)
        for rid in f.rule_ids:
            if rid not in cur.rule_ids:
                cur.rule_ids.append(rid)
        for aid in f.advisory_ids:
            if aid not in cur.advisory_ids:
                cur.advisory_ids.append(aid)
        cur.end_line = max(cur.end_line, f.end_line)
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[cur.severity]:
            cur.severity, cur.message, cur.cwe = f.severity, f.message, f.cwe or cur.cwe
    out = sorted(merged.values(), key=lambda f: (-SEVERITY_ORDER[f.severity], f.file_path, f.start_line))
    for f in out:
        f.fingerprint = fingerprint(
            f.category, f.file_path,
            f"{f.package}@{f.package_version}" if f.category == "vulnerable_dependency" else f.snippet,
        )
    return out
