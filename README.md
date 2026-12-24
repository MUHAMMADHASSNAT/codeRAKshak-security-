# CodeRakshak

Audits the source code of small PHP and Node.js websites, explains each problem, and (in later
steps) suggests and retests fixes. Defensive source-code analysis only: uploaded code is never run.

**Status: Step 3 in progress.** Done so far:
- ZIP upload → safe extraction → Semgrep scan → results page (Step 2)
- Accounts (register, log in, log out), projects, per-project scan history (Step 3, feature 1)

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

Start (two terminals). The database tables are created/updated automatically (Alembic) when the API starts.

```powershell
# Terminal 1: API on http://localhost:8000
cd D:\Project\coderakshak\backend
$env:CR_SANDBOX_MODE="local-dev"
$env:CR_SEMGREP_BIN="D:\Project\coderakshak\.tools-venv\Scripts\semgrep.exe"
.\.venv\Scripts\uvicorn app.main:app --port 8000

# Terminal 2: web app on http://localhost:3010  (3010, because 3000 is used by another project)
cd D:\Project\coderakshak\frontend
npm run dev
```

## Tests

```powershell
# Backend: unit + API tests (-m "not slow" skips the 1-3 minute real-Semgrep test)
cd backend; .\.venv\Scripts\python -m pytest

# Browser test in Microsoft Edge, with both servers running:
cd ..\backend\tests\fixtures\vulnapp
Compress-Archive -Force login.php,server.js,safe.js $env:TEMP\vulnapp.zip
cd ..\..\..\..\frontend
node e2e\flow.e2e.mjs $env:TEMP\vulnapp.zip
```

## Security of CodeRakshak itself (so far)

| Threat | Defence |
|---|---|
| Malicious ZIP (zip-slip, symlinks, zip bombs, Windows device names/ADS) | `app/ingest/zip_safe.py`, checked before anything is written |
| Huge uploads filling the disk | Body size limit enforced while the request streams in (`app/middleware.py`), before login/CSRF checks |
| Uploaded code run on the server | Never executed; scanned in a no-network Docker container (`docker` mode) |
| Password theft from the database | argon2id hashes; session tokens stored only as sha256 |
| Cross-site request forgery | Per-session CSRF token required on every POST/PATCH/DELETE; SameSite=Lax cookie |
| Session theft by page scripts | httpOnly cookie |
| Password guessing | Rate limit on login/register per IP; same error for unknown e-mail and wrong password |
| Seeing other users' data | Every project/scan lookup checks the owner; others get 404 |

## Sandbox modes

- `docker` (default, required for real use): each scan runs in a fresh container with no network,
  a read-only filesystem, all capabilities dropped, a non-root user and CPU/memory/process/time limits.
- `local-dev`: Semgrep runs directly on the PC. Semgrep only parses code, but this is **not isolated**.
  Every scan made this way is stored with `sandbox_mode=local-dev` and shows a red warning in the UI.

## Installing Docker (needed for the real sandbox)

Needs an administrator PowerShell and **two restarts**. Stop any long-running jobs first.

```powershell
wsl --install --no-distribution      # then restart Windows
winget install -e --id Docker.DockerDesktop   # then restart / log in again, start Docker Desktop once
```

This PC has 8 GB RAM, so limit WSL to 4 GB: create `C:\Users\<you>\.wslconfig` with

```
[wsl2]
memory=4GB
processors=2
```

## Known gaps (honest list)

- **Docker is not installed on the dev PC yet**, so the `docker` sandbox mode and
  `scanner-image/Dockerfile` are written but **not yet built or run**. Until then only `local-dev` has been tested.
- The job queue is an in-process thread (one scan at a time). Redis + RQ replaces it once Docker is available.
- SQLite is used for development; PostgreSQL (in Docker Compose) is not yet set up. Migrations are
  written for both, but have only been run on SQLite.
- Rate limits are kept in memory, so they reset when the API restarts and do not work across several
  API processes. They move to Redis with the queue.
- Only Semgrep so far. OSV-Scanner and Gitleaks come next.
- Semgrep on Windows has a fixed ~35–45 s startup delay, so scan times measured on Windows are
  not used in the evaluation.

## Third-party rules

Semgrep rules come from [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at a pinned
commit (see `scanner-image/fetch_rules.py`), under the Semgrep Rules License v1.0. They are downloaded,
not committed.
