# CodeRakshak

Audits the source code of small PHP and Node.js websites, explains each problem, and (in later
steps) suggests and retests fixes. Defensive source-code analysis only: uploaded code is never run.

**Status: Step 2 of the plan.** Working flow: upload a ZIP → safe extraction → Semgrep scan → results page.
The full README, deployment guide and evaluation report come in Step 4.

## Run it (Windows, development)

One-time setup:

```powershell
cd D:\Project\coderakshak
python -m venv .tools-venv; .\.tools-venv\Scripts\pip install semgrep==1.190.0
python scanner-image\fetch_rules.py          # downloads pinned rules (needs internet once)

cd backend
python -m venv .venv; .\.venv\Scripts\pip install -r requirements-dev.txt
cd ..\frontend; npm install
```

Start (two terminals):

```powershell
# Terminal 1: API on http://localhost:8000
cd D:\Project\coderakshak\backend
$env:CR_SANDBOX_MODE="local-dev"
$env:CR_SEMGREP_BIN="D:\Project\coderakshak\.tools-venv\Scripts\semgrep.exe"
.\.venv\Scripts\uvicorn app.main:app --port 8000

# Terminal 2: web app on http://localhost:3000
cd D:\Project\coderakshak\frontend
npm run dev
```

Tests: `cd backend; .\.venv\Scripts\python -m pytest` (`-m "not slow"` skips the real Semgrep test).

## Sandbox modes

- `docker` (default, required for real use): each scan runs in a fresh container with no network,
  a read-only filesystem, all capabilities dropped, a non-root user and CPU/memory/process/time limits.
- `local-dev`: Semgrep runs directly on the PC. Semgrep only parses code, but this is **not isolated**.
  Every scan made this way is stored with `sandbox_mode=local-dev` and shows a red warning in the UI.

## Known gaps in Step 2 (honest list)

- **Docker is not installed on the dev PC yet**, so the `docker` sandbox mode and
  `scanner-image/Dockerfile` are written but **not yet built or run**. Until then only `local-dev` has been tested.
- The job queue is an in-process thread (one scan at a time). Redis + RQ replaces it once Docker is available.
- SQLite is used for development; PostgreSQL (in Docker Compose) is not yet set up.
- No login yet (Step 3). Anyone who can reach the API can see all scans: run it only on localhost.
- Only Semgrep so far. OSV-Scanner and Gitleaks come next.
- Semgrep on Windows has a fixed ~35–45 s startup delay, so scan times measured on Windows are
  not used in the evaluation.

## Third-party rules

Semgrep rules come from [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at a pinned
commit (see `scanner-image/fetch_rules.py`), under the Semgrep Rules License v1.0. They are downloaded,
not committed.
