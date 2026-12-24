"""Download the offline OSV vulnerability databases for npm (Node.js) and Packagist (PHP).

Scans run with no network, so OSV-Scanner reads these files instead. Run this once before
scanning, and again regularly (for example daily) to get new advisories:

    python scanner-image/fetch_osv_db.py [target-folder]

Default target: ~/.coderakshak/tools/osv-db (the backend's CR_OSV_DB_DIR default).
Layout written: <target>/osv-scalibr/<Ecosystem>/all.zip, the layout OSV-Scanner 2.x expects
for OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY. npm's file is large (about 225 MB in Dec 2026).
"""
from __future__ import annotations

import datetime as dt
import json
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ["npm", "Packagist"]


def download(ecosystem: str, target: Path) -> int:
    dest_dir = target / "osv-scalibr" / ecosystem
    dest_dir.mkdir(parents=True, exist_ok=True)
    tmp = dest_dir / "all.zip.part"
    with urllib.request.urlopen(f"{BASE}/{ecosystem}/all.zip", timeout=60) as resp, open(tmp, "wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)
    with zipfile.ZipFile(tmp) as zf:  # refuse a broken download
        count = len(zf.namelist())
    tmp.replace(dest_dir / "all.zip")
    return count


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / ".coderakshak" / "tools" / "osv-db"
    info = {"downloaded_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "advisories": {}}
    for eco in ECOSYSTEMS:
        n = download(eco, target)
        info["advisories"][eco] = n
        print(f"{eco}: {n} advisories")
    (target / "DOWNLOADED.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(f"Saved to {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
