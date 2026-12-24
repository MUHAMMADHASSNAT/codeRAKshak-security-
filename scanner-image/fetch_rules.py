"""Download the open Semgrep rules for PHP, JavaScript and TypeScript at a pinned commit.

The rules are under the Semgrep Rules License v1.0 (https://semgrep.dev/legal/rules-license),
so they are fetched by this script instead of being committed to our repository.

Run once, with network, BEFORE scanning. Scans themselves run with no network.

    python scanner-image/fetch_rules.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "https://github.com/semgrep/semgrep-rules.git"
# Pinned commit. Change it on purpose only, and record the change in the evaluation notes.
COMMIT = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
LANG_DIRS = ["php", "javascript", "typescript"]
# Vendor rules replaced by our own rule in rules/custom/ (see docs/custom-rules.md for why).
REPLACED = {
    # Flags every Express app that does not import the old `csurf` package, including apps that
    # use csrf-sync / csrf-csrf and token-only APIs with no cookies. Replaced by
    # js-missing-csrf-middleware, which only fires on cookie-session apps with no CSRF defence.
    "javascript/express/security/audit/express-check-csurf-middleware-usage.yaml",
}

HERE = Path(__file__).resolve().parent
DEST = HERE / "rules" / "vendor"


def run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=cwd, check=True)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "semgrep-rules"
        repo.mkdir()
        run(["git", "init", "-q"], repo)
        run(["git", "remote", "add", "origin", REPO], repo)
        run(["git", "fetch", "-q", "--depth", "1", "origin", COMMIT], repo)
        run(["git", "checkout", "-q", "FETCH_HEAD"], repo)

        if DEST.exists():
            shutil.rmtree(DEST)
        DEST.mkdir(parents=True)
        count = 0
        for lang in LANG_DIRS:
            for rule in (repo / lang).rglob("*.yaml"):
                if rule.relative_to(repo).as_posix() in REPLACED:
                    continue
                target = DEST / rule.relative_to(repo)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(rule, target)
                count += 1
        shutil.copyfile(repo / "LICENSE", DEST / "LICENSE")
        (DEST / "COMMIT").write_text(COMMIT + "\n", encoding="utf-8")
    print(f"Copied {count} rule files from semgrep-rules@{COMMIT[:7]} to {DEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
